import * as cdk from "aws-cdk-lib";
import * as codebuild from "aws-cdk-lib/aws-codebuild";
import * as ecr from "aws-cdk-lib/aws-ecr";
import * as s3 from "aws-cdk-lib/aws-s3";
import type { Construct } from "constructs";

/**
 * Builds and publishes the Rust egress proxy image without local Docker (R-PRX-10, R-NET-01).
 *
 * Flow: `deploy/build-proxy-image.sh` zips the repository, uploads it to `SourceBucket`, and
 * starts the CodeBuild project. CodeBuild builds `examples/screenshot-tenant/proxy/Dockerfile` on
 * an arm64 host (the Fargate task is arm64) and pushes the image to the ECR repository. The tenant
 * stack then takes the resulting URI through `-c proxyImageUri=...`.
 */
export class ProxyImageBuildStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    const repository = new ecr.Repository(this, "ProxyRepo", {
      imageScanOnPush: true,
      imageTagMutability: ecr.TagMutability.IMMUTABLE,
      lifecycleRules: [{ maxImageCount: 20 }],
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      emptyOnDelete: true,
    });

    const sourceBucket = new s3.Bucket(this, "SourceBucket", {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      encryption: s3.BucketEncryption.S3_MANAGED,
      lifecycleRules: [{ expiration: cdk.Duration.days(14) }],
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
    });

    const project = new codebuild.Project(this, "ProxyImageProject", {
      source: codebuild.Source.s3({ bucket: sourceBucket, path: "proxy-source.zip" }),
      environment: {
        buildImage: codebuild.LinuxArmBuildImage.AMAZON_LINUX_2023_STANDARD_3_0,
        computeType: codebuild.ComputeType.LARGE,
        privileged: true, // required for the docker daemon
      },
      environmentVariables: {
        REPO_URI: { value: repository.repositoryUri },
      },
      timeout: cdk.Duration.minutes(60),
      buildSpec: codebuild.BuildSpec.fromObject({
        version: "0.2",
        phases: {
          pre_build: {
            commands: [
              'REGISTRY="${REPO_URI%%/*}"',
              'aws ecr get-login-password --region "$AWS_REGION" | docker login --username AWS --password-stdin "$REGISTRY"',
              'TAG="src-$(sha256sum Cargo.lock | cut -c1-12)-$(date +%s)"',
            ],
          },
          build: {
            commands: [
              'docker build -f examples/screenshot-tenant/proxy/Dockerfile -t "$REPO_URI:$TAG" .',
              'docker push "$REPO_URI:$TAG"',
            ],
          },
          post_build: {
            commands: [
              'DIGEST="$(aws ecr describe-images --repository-name "${REPO_URI#*/}" --image-ids imageTag="$TAG" --query "imageDetails[0].imageDigest" --output text)"',
              'echo "PROXY_IMAGE_URI=$REPO_URI@$DIGEST"',
            ],
          },
        },
      }),
    });
    repository.grantPullPush(project);
    // describe-images for the digest
    repository.grant(project, "ecr:DescribeImages");

    new cdk.CfnOutput(this, "ProxyRepositoryUri", { value: repository.repositoryUri });
    new cdk.CfnOutput(this, "SourceBucketName", { value: sourceBucket.bucketName });
    new cdk.CfnOutput(this, "BuildProjectName", { value: project.projectName });
  }
}
