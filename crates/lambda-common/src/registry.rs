//! Reads the task type registry the control plane stack stores in an SSM parameter
//! (`REGISTRY_PARAMETER`). The text is the deploy-time registry file; handlers read it per
//! invocation so a registry update takes effect without a redeploy.
use aws_sdk_ssm::Client;
use hermit_registry::{RegistryFile, TaskTypeConfig};

#[derive(Debug, thiserror::Error)]
pub enum RegistryLoadError {
    #[error("registry parameter could not be read")]
    Read,
    #[error("registry parameter is empty")]
    Empty,
    #[error("registry parameter is not a valid registry file")]
    Parse,
}

/// Parsed registry content for runtime lookups.
#[derive(Debug, Clone)]
pub struct RuntimeRegistry {
    file: RegistryFile,
}

impl RuntimeRegistry {
    pub fn parse(text: &str) -> Result<Self, RegistryLoadError> {
        RegistryFile::parse(text)
            .map(|file| RuntimeRegistry { file })
            .map_err(|_| RegistryLoadError::Parse)
    }

    pub fn get(&self, task_type: &str) -> Option<&TaskTypeConfig> {
        self.file.task_types.iter().find(|t| t.id == task_type)
    }

    /// Reads and parses the parameter. Error values are fixed strings: the parameter text is
    /// never echoed.
    pub async fn load(client: &Client, parameter: &str) -> Result<Self, RegistryLoadError> {
        let out = client
            .get_parameter()
            .name(parameter)
            .send()
            .await
            .map_err(|_| RegistryLoadError::Read)?;
        let text = out
            .parameter()
            .and_then(|p| p.value())
            .filter(|v| !v.trim().is_empty())
            .ok_or(RegistryLoadError::Empty)?;
        Self::parse(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_looks_up_task_types() {
        let text = r#"{"task_types":[{"id":"screenshot","function":"arn:aws:lambda:us-east-1:111122223333:function:f",
            "delivery":"s3","output_access":"presigned","credentials":"none","timeout_seconds":60,
            "max_input_bytes":1024,"input_mode":"inline","network":"none"}]}"#;
        let r = RuntimeRegistry::parse(text).unwrap();
        assert_eq!(r.get("screenshot").unwrap().timeout_seconds, 60);
        assert!(r.get("other").is_none());
        assert!(RuntimeRegistry::parse("not json").is_err());
    }
}
