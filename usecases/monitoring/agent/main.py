"""AgentCore Runtime entrypoint (HTTP protocol: POST /invocations, GET /ping on port 8080).

Configuration comes from environment variables set by agent_stack.py. The payload is never logged. Not imported by the
tests: they call ``agent_runtime.handle`` with injected dependencies.
"""

import json
import logging
import os
from pathlib import Path

import boto3

import agent_runtime
import invocation_token
import mcp_connection
import net_guard
import proposal
import skill_bundle

logging.basicConfig(level=os.environ.get('LOG_LEVEL', 'INFO'))
HERE = Path(__file__).resolve().parent


def build_deps() -> agent_runtime.RuntimeDeps:
    env = os.environ
    region = env['AWS_REGION']
    kms = boto3.client('kms', region_name=region)
    secrets = boto3.client('secretsmanager', region_name=region)
    lambda_client = boto3.client('lambda', region_name=region)
    token_key = invocation_token.KmsPublicKey(env['TOKEN_KEY_ID'], kms)
    mcp_url = env['MCP_RUNTIME_URL']
    credentials = boto3.Session().get_credentials()

    def validator(text: str, kind: str, target_region: str) -> dict:
        response = lambda_client.invoke(FunctionName=env['VALIDATOR_FUNCTION'], Payload=json.dumps(
            {'template': text, 'type': kind, 'region': target_region}).encode())
        return json.loads(response['Payload'].read())

    def stored_key() -> str:
        return secrets.get_secret_value(SecretId=env['MODEL_SECRET_ID'])['SecretString']

    return agent_runtime.RuntimeDeps(
        audience=env['AGENT_AUDIENCE'], public_key_provider=token_key.get,
        record_signer=invocation_token.KmsSigner(env['RECORD_KEY_ID'], kms),
        endpoint_policy=net_guard.EndpointPolicy.from_env(env),
        mcp_client_factory=lambda conversation: mcp_connection.make_client(
            mcp_url, region, conversation, credentials=credentials),
        stored_key_reader=stored_key, validator=validator, library=proposal.template_library.load_library(),
        skill=skill_bundle.load_bundle(HERE / env.get('BUNDLE_DIR', 'bundle')))


def create_app():
    from bedrock_agentcore.runtime import BedrockAgentCoreApp
    app = BedrockAgentCoreApp()
    deps = build_deps()

    @app.entrypoint
    async def invoke(payload, context=None):
        async for event in agent_runtime.handle(payload, deps):
            yield event

    return app


if __name__ == '__main__':
    create_app().run()
