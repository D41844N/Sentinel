"""
Sentinel MCP Client.

Connects to the Sentinel MCP server, intercepts user prompts, scans for PII,
applies compliance policies from the knowledge graph, and sends safe prompts to Gemini.
"""

import os
import json
import asyncio
import textwrap
from google import genai
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

client = genai.Client()


async def run_sentinel():
    """Main entry point for the Sentinel agent."""
    print("[SYSTEM] Booting Sentinel MCP Client...")

    server_params = StdioServerParameters(
        command="uv", args=["run", "mcp_server.py"], env=os.environ.copy()
    )

    async with stdio_client(server_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            print("[SYSTEM] Connected to MCP Server via stdio.")

            dirty_prompt = "Please send the invoice for John to john.doe@example.com and charge it to his card 4111 1111 1111 1111."
            print(f"\n  [SENTINEL] Intercepting: {dirty_prompt}")

            print("[SENTINEL] Requesting 'scan_text_for_pii' over MCP...")
            scan_result = await session.call_tool(
                "scan_text_for_pii", arguments={"text": dirty_prompt}
            )

            detections_text = scan_result.content[0].text
            detections = json.loads(detections_text)

            if not detections:
                print("[SENTINEL] No PII detected. Proceeding.")
                safe_prompt = dirty_prompt
            else:
                print(
                    f"[SENTINEL] Detected {len(detections)} sensitive entities. Consulting Graph Policy..."
                )
                safe_prompt = dirty_prompt

                for d in detections:
                    entity = d["entity_type"]
                    text_to_mask = d["detected_text"]

                    policy_result = await session.call_tool(
                        "check_compliance_policy", arguments={"entity_type": entity}
                    )

                    policy_rule = policy_result.content[0].text
                    print(
                        f"   -> Graph Rule for {entity}: {policy_rule.split('MUST BE ')[-1]}"
                    )

                    if "REDACT_ENTIRELY" in policy_rule:
                        safe_prompt = safe_prompt.replace(
                            text_to_mask, f"[REDACTED {entity}]"
                        )
                    elif "MASK_ALL_BUT_LAST_4" in policy_rule:
                        masked = "*" * (len(text_to_mask) - 4) + text_to_mask[-4:]
                        safe_prompt = safe_prompt.replace(text_to_mask, masked)

            print(f"\n[SAFE PROMPT TO LLM]: {safe_prompt}\n")
            print("[GEMINI] Processing safe request...\n")

            try:
                prompt = textwrap.dedent(f"""
                    Draft a professional, fully-formatted confirmation email to the billing department based on this customer message: {safe_prompt}
                    
                    Please ensure the email includes a subject line, a professional greeting, and a formal sign-off.
                    
                    Output only the final email draft. No security warnings, disclaimers, or conversational text outside of the email body.
                """).strip()
                response = await client.aio.models.generate_content(
                    model="gemma-3-27b-it",
                    contents=prompt,
                )
                print(f"FINAL RESPONSE:\n{response.text}")
            except Exception as e:
                print(f"Gemma API Error: {e}")


if __name__ == "__main__":
    asyncio.run(run_sentinel())
