"""Check multiple pipeline providers against a running local app."""

if __name__ == "__main__":
    from test_pipeline_api import run_smoke

    run_smoke(["gitlab", "tekton", "aws_codepipeline", "harness"], "java")
