//! `InvokeWithResponseStream` adapter behind `hermit_streamer::StreamInvoker` (R-STR-01,
//! R-TEN-01).
//!
//! The call is made once, with SDK retries disabled (R-STR-09). A pump task on the tokio runtime
//! reads the event stream and hands each payload chunk to the blocking reader through a channel of
//! capacity one, so the pump stops pulling from Lambda while the reader (and so the caller) is
//! slow. Streamed bytes are never logged, parsed or stored (R-STR-02), and every error is a fixed
//! code (R-SEC-01).
use std::collections::VecDeque;
use std::time::Duration;

use aws_sdk_lambda::config::retry::RetryConfig;
use aws_sdk_lambda::types::{
    InvokeWithResponseStreamResponseEvent, ResponseStreamingInvocationType,
};
use aws_sdk_lambda::Client;
use hermit_streamer::{InvokeError, StreamInvoker, StreamRead, TenantStream};
use tokio::sync::mpsc;

use crate::clients::Bridge;

enum Item {
    Chunk(Vec<u8>),
    End { function_error: bool },
    Broken,
}

pub struct LambdaStreamInvoker {
    client: Client,
    bridge: Bridge,
}

impl LambdaStreamInvoker {
    pub fn new(client: Client, bridge: Bridge) -> Self {
        LambdaStreamInvoker { client, bridge }
    }
}

impl StreamInvoker for LambdaStreamInvoker {
    fn invoke_stream(
        &self,
        function: &str,
        tenant_id: &str,
        payload: &[u8],
    ) -> Result<Box<dyn TenantStream>, InvokeError> {
        // One attempt only (STREAM_INVOKE_MAX_ATTEMPTS): a retry would re-run untrusted input.
        let call = self
            .client
            .invoke_with_response_stream()
            .function_name(function)
            .tenant_id(tenant_id)
            .invocation_type(ResponseStreamingInvocationType::RequestResponse)
            .payload(aws_smithy_types::Blob::new(payload))
            .customize()
            .config_override(
                aws_sdk_lambda::Config::builder().retry_config(RetryConfig::disabled()),
            )
            .send();
        let out = self.bridge.run(call).map_err(|_| InvokeError)?;
        if out.status_code != 200 {
            return Err(InvokeError);
        }
        let mut events = out.event_stream;
        let (tx, rx) = mpsc::channel::<Item>(1);
        self.bridge.run(async move {
            tokio::spawn(async move {
                loop {
                    let item = match events.recv().await {
                        Ok(Some(InvokeWithResponseStreamResponseEvent::PayloadChunk(c))) => {
                            match c.payload {
                                Some(b) => Item::Chunk(b.into_inner()),
                                None => continue,
                            }
                        }
                        Ok(Some(InvokeWithResponseStreamResponseEvent::InvokeComplete(c))) => {
                            Item::End {
                                function_error: c.error_code.is_some(),
                            }
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) | Err(_) => Item::Broken,
                    };
                    let last = !matches!(item, Item::Chunk(_));
                    // The reader dropped: stop pulling. The invocation itself keeps running
                    // (R-STR-06); only our side of the stream is released.
                    if tx.send(item).await.is_err() || last {
                        return;
                    }
                }
            });
        });
        Ok(Box::new(LambdaTenantStream {
            rx,
            bridge: self.bridge.clone(),
            pending: VecDeque::new(),
            finished: None,
        }))
    }
}

struct LambdaTenantStream {
    rx: mpsc::Receiver<Item>,
    bridge: Bridge,
    /// Remainder of the last chunk when it was larger than the caller's buffer.
    pending: VecDeque<u8>,
    finished: Option<StreamRead>,
}

impl LambdaTenantStream {
    fn fill(&mut self, buf: &mut [u8]) -> StreamRead {
        let n = self.pending.len().min(buf.len());
        for (slot, b) in buf.iter_mut().zip(self.pending.drain(..n)) {
            *slot = b;
        }
        StreamRead::Data(n)
    }
}

impl TenantStream for LambdaTenantStream {
    fn read(&mut self, buf: &mut [u8], wait: Duration) -> StreamRead {
        if !self.pending.is_empty() {
            return self.fill(buf);
        }
        if let Some(done) = self.finished {
            return done;
        }
        let rx = &mut self.rx;
        match self
            .bridge
            .run(async { tokio::time::timeout(wait, rx.recv()).await })
        {
            Err(_) => StreamRead::Idle,
            Ok(Some(Item::Chunk(bytes))) => {
                self.pending.extend(bytes);
                self.fill(buf)
            }
            Ok(Some(Item::End { function_error })) => {
                let r = StreamRead::End { function_error };
                self.finished = Some(r);
                r
            }
            Ok(Some(Item::Broken)) | Ok(None) => {
                self.finished = Some(StreamRead::Broken);
                StreamRead::Broken
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream_with(items: Vec<Item>) -> LambdaTenantStream {
        let (tx, rx) = mpsc::channel(8);
        for i in items {
            tx.try_send(i).ok().unwrap();
        }
        LambdaTenantStream {
            rx,
            bridge: Bridge::current(),
            pending: VecDeque::new(),
            finished: None,
        }
    }

    #[tokio::test]
    async fn oversized_chunks_are_split_to_the_buffer_and_end_is_sticky() {
        let mut s = stream_with(vec![
            Item::Chunk(vec![1, 2, 3, 4, 5]),
            Item::End {
                function_error: true,
            },
        ]);
        let out = Bridge::blocking(move || {
            let mut buf = [0u8; 2];
            let w = Duration::from_millis(50);
            let mut got = Vec::new();
            let mut reads = Vec::new();
            for _ in 0..5 {
                let r = s.read(&mut buf, w);
                if let StreamRead::Data(n) = r {
                    got.extend_from_slice(&buf[..n]);
                }
                reads.push(r);
            }
            (got, reads)
        })
        .await
        .unwrap();
        assert_eq!(out.0, vec![1, 2, 3, 4, 5]);
        assert_eq!(
            out.1[3],
            StreamRead::End {
                function_error: true
            }
        );
        assert_eq!(
            out.1[4],
            StreamRead::End {
                function_error: true
            }
        );
    }

    #[tokio::test]
    async fn empty_channel_reads_idle_and_closed_channel_is_broken() {
        let (tx, rx) = mpsc::channel::<Item>(1);
        let mut s = LambdaTenantStream {
            rx,
            bridge: Bridge::current(),
            pending: VecDeque::new(),
            finished: None,
        };
        let (a, b) = Bridge::blocking(move || {
            let mut buf = [0u8; 4];
            let a = s.read(&mut buf, Duration::from_millis(10));
            drop(tx);
            let b = s.read(&mut buf, Duration::from_millis(10));
            (a, b)
        })
        .await
        .unwrap();
        assert_eq!(a, StreamRead::Idle);
        assert_eq!(b, StreamRead::Broken);
    }
}
