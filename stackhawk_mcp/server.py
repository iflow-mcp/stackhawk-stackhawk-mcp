#!/usr/bin/env python3
"""
StackHawk MCP Server -

This MCP server provides security monitoring and analytics capabilities by integrating
with the StackHawk API. It offers tools for both developer integration and security
team analytics across applications and vulnerabilities.
"""

import asyncio
import json
import logging
import sys
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urljoin
import glob
import os
import re
import subprocess

import httpx
import yaml
from jsonschema import validate, ValidationError
from mcp.server import Server
from mcp.server import NotificationOptions
from mcp.server.models import InitializationOptions
from mcp.types import Resource, Tool, TextContent, ImageContent, EmbeddedResource, LoggingLevel
import mcp.server.stdio
import mcp.types as types
from stackhawk_mcp import __version__

# Configure logging to stderr so Claude Desktop can see it
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stderr)],
)
logger = logging.getLogger("stackhawk-mcp")

STACKHAWK_MCP_VERSION = __version__


def debug_print(message):
    """Print debug messages to stderr for Claude Desktop"""
    print(f"[DEBUG] {message}", file=sys.stderr, flush=True)


class StackHawkClient:
    """Client for interacting with the StackHawk API"""

    # List of valid tech flags from StackHawk documentation
    VALID_TECH_FLAGS = {
        "Db",
        "Db.MySQL",
        "Db.PostgreSQL",
        "Db.Microsoft SQL Server",
        "Db.Oracle",
        "Db.SQLite",
        "Db.Microsoft Access",
        "Db.Firebird",
        "Db.SAP MaxDB",
        "Db.Sybase",
        "Db.IBM DB2",
        "Db.HypersonicSQL",
        "Db.MongoDB",
        "Db.CouchDB",
        "Language",
        "Language.ASP",
        "Language.C",
        "Language.Java",
        "Language.Java.Spring",
        "Language.JavaScript",
        "Language.JSP/Servlet",
        "Language.PHP",
        "Language.Python",
        "Language.Ruby",
        "Language.XML",
        "OS",
        "OS.Linux",
        "OS.MacOS",
        "OS.Windows",
        "SCM",
        "SCM.Git",
        "SCM.SVN",
        "WS",
        "WS.Apache",
        "WS.IIS",
    }

    def __init__(self, api_key: str, base_url: str = "https://api.stackhawk.com"):
        self.api_key = api_key
        self.base_url = base_url
        self.access_token: Optional[str] = None
        self.token_expires_at: Optional[datetime] = None
        self._client: Optional[httpx.AsyncClient] = None
        self._authenticated = False

    async def _get_client(self):
        """Get or create HTTP client"""
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=30.0, headers={"User-Agent": f"StackHawk-MCP/{STACKHAWK_MCP_VERSION}"}
            )
        return self._client

    async def _ensure_authenticated(self):
        """Ensure we have a valid access token"""
        if (
            not self._authenticated
            or not self.access_token
            or (self.token_expires_at and datetime.now() >= self.token_expires_at)
        ):
            await self._authenticate()

    async def _authenticate(self):
        """Authenticate with the StackHawk API"""
        try:
            client = await self._get_client()
            response = await client.get(
                f"{self.base_url}/api/v1/auth/login", headers={"X-ApiKey": self.api_key}
            )
            response.raise_for_status()

            data = response.json()
            self.access_token = data["token"]
            # JWT tokens typically expire in 30 minutes, refresh after 25 minutes
            self.token_expires_at = datetime.now() + timedelta(minutes=25)
            self._authenticated = True

            debug_print("Successfully authenticated with StackHawk API")
        except Exception as e:
            debug_print(f"Authentication failed: {e}")
            raise

    async def _make_request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        """Make an authenticated request to the StackHawk API"""
        await self._ensure_authenticated()

        headers = kwargs.pop("headers", {})
        headers["Authorization"] = f"Bearer {self.access_token}"

        url = urljoin(self.base_url, endpoint)

        try:
            client = await self._get_client()
            response = await client.request(method, url, headers=headers, **kwargs)
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as e:
            debug_print(f"API request failed: {e.response.status_code} {e.response.text}")
            raise
        except Exception as e:
            debug_print(f"Request error: {e}")
            raise

    async def get_user_info(self) -> Dict[str, Any]:
        """Get current user information"""
        return await self._make_request("GET", "/api/v1/user")

    async def list_applications(self, org_id: str, **params) -> Dict[str, Any]:
        """List applications for an organization"""
        return await self._make_request("GET", f"/api/v2/org/{org_id}/apps", params=params)

    async def list_environments(self, org_id: str, **params) -> Dict[str, Any]:
        """List environments for an organization"""
        return await self._make_request("GET", f"/api/v2/org/{org_id}/envs", params=params)

    async def get_application(self, app_id: str) -> Dict[str, Any]:
        """Get details for a specific application"""
        return await self._make_request("GET", f"/api/v1/app/{app_id}")

    async def list_scans(self, org_id: str, **params) -> Dict[str, Any]:
        """List scans for an organization"""
        return await self._make_request("GET", f"/api/v1/scan/{org_id}", params=params)

    async def list_organization_findings(
        self, org_id: str, all_results: bool = False, **params
    ) -> Dict[str, Any]:
        """List organization-wide findings, with optional pagination for all results."""
        endpoint = f"/api/v1/reports/org/{org_id}/findings"
        if all_results:
            findings = await self._fetch_all_pages(endpoint, params)
            return {"findings": findings}
        else:
            return await self._make_request("GET", endpoint, params=params)

    async def get_organization_findings_detailed(
        self, org_id: str, all_results: bool = False, **params
    ) -> Dict[str, Any]:
        """Get detailed organization findings with comprehensive filtering options and optional pagination."""
        endpoint = f"/api/v1/reports/org/{org_id}/findings"
        if all_results:
            findings = await self._fetch_all_pages(endpoint, params)
            return {"findings": findings}
        else:
            default_params = {"pageSize": 100}
            default_params.update(params)
            return await self._make_request("GET", endpoint, params=default_params)

    async def get_application_findings(
        self, app_id: str, org_id: str, all_results: bool = False, **params
    ) -> Dict[str, Any]:
        """Get findings for a specific application, with optional pagination for all results."""
        endpoint = f"/api/v1/reports/org/{org_id}/findings"
        default_params = {"pageSize": 100, "appIds": app_id}
        default_params.update(params)
        if all_results:
            findings = await self._fetch_all_pages(endpoint, default_params)
            return {"findings": findings}
        else:
            return await self._make_request("GET", endpoint, params=default_params)

    async def get_application_findings_summary(
        self, app_id: str, org_id: str, all_results: bool = False, **params
    ) -> Dict[str, Any]:
        """Get summary of findings for a specific application, with optional pagination for all results."""
        endpoint = f"/api/v1/reports/org/{org_id}/findings"
        default_params = {"pageSize": 50, "appIds": app_id}
        default_params.update(params)
        if all_results:
            findings = await self._fetch_all_pages(endpoint, default_params)
            return {"findings": findings}
        else:
            return await self._make_request("GET", endpoint, params=default_params)

    async def list_teams(self, org_id: str, **params) -> Dict[str, Any]:
        """List teams for an organization"""
        return await self._make_request("GET", f"/api/v1/org/{org_id}/teams", params=params)

    async def get_yaml_schema(self) -> Dict[str, Any]:
        """Get the StackHawk YAML configuration schema from the official URL"""
        # Use the official StackHawk schema URL
        schema_url = "https://download.stackhawk.com/hawk/jsonschema/hawkconfig.json"

        try:
            client = await self._get_client()
            response = await client.get(schema_url)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            debug_print(f"Failed to fetch schema from {schema_url}: {e}")
            raise

    async def close(self):
        """Close the HTTP client"""
        if self._client:
            await self._client.aclose()

    async def _fetch_all_pages(self, endpoint: str, params: dict) -> list:
        """Fetch all pages of findings from a paginated StackHawk API endpoint using integer pageToken."""
        all_findings = []
        page_token = 0
        page_size = params.get("pageSize", 1000)
        page_count = 0

        debug_print(f"Starting pagination for {endpoint} with pageSize={page_size}")

        while True:
            page_count += 1
            page_params = dict(params)
            page_params["pageSize"] = page_size
            page_params["pageToken"] = page_token
            debug_print(f"Fetching page {page_count} with pageToken={page_token}")

            response = await self._make_request("GET", endpoint, params=page_params)
            findings = response.get("findings") or response.get("sensitiveDataFindings") or []
            all_findings.extend(findings)

            debug_print(
                f"Page {page_count}: got {len(findings)} findings, total so far: {len(all_findings)}"
            )

            if len(findings) < page_size:
                debug_print(f"No more pages, total findings: {len(all_findings)}")
                break
            page_token += 1

        return all_findings

    async def _get_project_open_stackhawk_issues(self, config_path: str = None) -> dict:
        """Discover StackHawk config, extract applicationId, and summarize open issues for the app."""
        import os
        import yaml

        # 1. Discover config file if not provided
        if not config_path:
            candidates = glob.glob("stackhawk.y*ml") + glob.glob("stackhawk*.y*ml")
            if not candidates:
                return {"error": "No StackHawk config file found in current directory."}
            config_path = candidates[0]
        abs_config_path = os.path.abspath(config_path)
        print(f"[DEBUG] Looking for config at: {abs_config_path}")
        if not os.path.exists(abs_config_path):
            print(f"[DEBUG] File not found: {abs_config_path}")
            return {"error": f"Config file not found: {abs_config_path}"}

        # 2. Parse config for applicationId and failureThreshold
        try:
            with open(abs_config_path, "r") as f:
                config = yaml.safe_load(f)
            app_id = config.get("app", {}).get("applicationId")
            if not app_id:
                return {"error": f"No applicationId found in {abs_config_path}"}
            # Always look for failureThreshold in hawk section
            failure_threshold = None
            if "hawk" in config and "failureThreshold" in config["hawk"]:
                failure_threshold = config["hawk"]["failureThreshold"]
            # Normalize threshold (capitalize)
            if failure_threshold:
                failure_threshold = failure_threshold.capitalize()
        except Exception as e:
            print(f"[DEBUG] Error parsing config: {e}")
            return {"error": f"Failed to parse config: {e}"}

        # 3. Fetch open vulnerabilities for this app
        try:
            result = await self._get_application_vulnerabilities(
                app_id, severity_filter="All", max_results=1000
            )
            findings = result.get("findings", [])
            # Only include findings that are High, Medium, or >= failureThreshold
            allowed_severities = ["High", "Medium"]
            if failure_threshold and failure_threshold not in allowed_severities:
                allowed_severities.append(failure_threshold)
            filtered_findings = [f for f in findings if f.get("findingRisk") in allowed_severities]
            return {
                "config_path": abs_config_path,
                "applicationId": app_id,
                "failureThreshold": failure_threshold or "High/Medium",
                "open_issues_summary": self._calculate_severity_breakdown(filtered_findings),
                "totalOpenIssues": len(filtered_findings),
                "openIssues": filtered_findings,
                "note": "Returned issues are High, Medium, or at/above the configured failureThreshold (if set in hawk section) so chat can help fix them.",
            }
        except Exception as e:
            print(f"[DEBUG] Error fetching vulnerabilities: {e}")
            return {"error": f"Failed to fetch vulnerabilities: {e}"}

    async def set_application_tech_flags(self, app_id: str, tech_flags: dict) -> dict:
        """Update the technology flags for a StackHawk application. Only valid flags are sent."""
        if not isinstance(tech_flags, dict):
            raise ValueError("tech_flags must be a dictionary")
        filtered_flags = {k: bool(v) for k, v in tech_flags.items() if k in self.VALID_TECH_FLAGS}
        if not filtered_flags:
            raise ValueError("No valid tech flags provided.")
        payload = {"techFlags": filtered_flags}
        return await self._make_request("PUT", f"/api/v1/app/{app_id}/policy/flags", json=payload)

    async def create_application(
        self,
        org_id: str,
        app_name: str,
        language: str = None,
        frameworks: list = None,
        tech_flags: dict = None,
    ) -> dict:
        """Create a new StackHawk application in the given org, and set tech flags if provided."""
        payload = {
            "name": app_name,
        }
        if language:
            payload["language"] = language
        if frameworks:
            payload["frameworks"] = frameworks
        # Do not send techFlags on creation, must be set after
        app = await self._make_request("POST", f"/api/v1/org/{org_id}/app", json=payload)
        # Set tech flags if provided
        if tech_flags and "id" in app:
            await self.set_application_tech_flags(app["id"], tech_flags)
            # Optionally, fetch the updated app object
            app = await self.get_application(app["id"])
        return app

    async def run_stackhawk_scan(self, config_path: str = "stackhawk.yml") -> dict:
        """
        Run a StackHawk scan using the CLI, stream output, and return a summary of findings.
        Now always runs from the directory containing the config file.
        """
        import os
        import glob
        import asyncio

        # 1. Find the config file (absolute path)
        if not os.path.isabs(config_path):
            # Search up the tree for the config file
            search_dir = os.getcwd()
            found = False
            while True:
                candidate = os.path.join(search_dir, config_path)
                if os.path.isfile(candidate):
                    config_path = os.path.abspath(candidate)
                    found = True
                    break
                parent = os.path.dirname(search_dir)
                if parent == search_dir:
                    break
                search_dir = parent
            if not found:
                # Try glob for stackhawk*.y*ml
                search_dir = os.getcwd()
                while True:
                    for pat in [
                        "stackhawk.yml",
                        "stackhawk.yaml",
                        "stackhawk*.yml",
                        "stackhawk*.yaml",
                    ]:
                        for match in glob.glob(os.path.join(search_dir, pat)):
                            config_path = os.path.abspath(match)
                            found = True
                            break
                        if found:
                            break
                    if found:
                        break
                    parent = os.path.dirname(search_dir)
                    if parent == search_dir:
                        break
                    search_dir = parent
            if not found:
                return {
                    "success": False,
                    "error": f"Could not find StackHawk config file (tried {config_path})",
                }
        # 2. cd to the directory containing the config
        config_dir = os.path.dirname(config_path)
        config_filename = os.path.basename(config_path)
        api_key = self.api_key
        cmd = ["hawk", "--api-key", api_key, "scan", config_filename]
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, cwd=config_dir, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
        except FileNotFoundError:
            return {
                "success": False,
                "error": "hawk CLI not installed",
                "install_instructions": (
                    "The StackHawk CLI (hawk) is not installed or not on your PATH.\n\n"
                    "## Install Instructions\n"
                    "1. Download from https://docs.stackhawk.com/download.html\n"
                    "2. The API key you are using for this MCP will work for the CLI, "
                    "but you can run `hawk init` to set it up correctly\n"
                    "3. Make sure your application is running and accessible\n"
                    "4. Then retry: `hawk scan`"
                ),
            }
        stdout_lines = []
        stderr_lines = []
        # Stream output
        while True:
            line = await process.stdout.readline()
            if not line:
                break
            decoded = line.decode().rstrip()
            stdout_lines.append(decoded)
            # Optionally, stream to LLM/chat here
        # Wait for process to finish
        await process.wait()
        # Collect stderr
        while True:
            line = await process.stderr.readline()
            if not line:
                break
            stderr_lines.append(line.decode().rstrip())
        # Try to find a summary in the output
        findings_summary = None
        for l in stdout_lines:
            if "Findings Summary" in l or "Findings:" in l:
                findings_summary = l
        return {
            "success": process.returncode == 0,
            "stdout": stdout_lines,
            "stderr": stderr_lines,
            "findings_summary": findings_summary,
            "note": f"Scan output and summary returned. Ran from {config_dir}. For more details, check the StackHawk dashboard or ask for findings in chat.",
        }

    async def _get_application_vulnerabilities(
        self,
        app_id: str = None,
        severity_filter: str = "All",
        include_remediation: bool = True,
        max_results: int = 100,
        app_name: str = None,
        triage_mode: bool = False,
        failure_threshold: str = None,
        config_path: str = None,
        config_content: str = None,
        **kwargs,
    ) -> Dict[str, Any]:
        """Get vulnerabilities for a specific application, with optional triage filtering (at/above failure threshold)."""
        import os
        import yaml

        try:
            # 1. If triage_mode, parse config for failure_threshold if not provided
            if triage_mode and not failure_threshold:
                if config_content:
                    try:
                        config = yaml.safe_load(config_content)
                        failure_threshold = config.get("hawk", {}).get("failureThreshold")
                        if not app_id:
                            app_id = config.get("app", {}).get("applicationId")
                    except Exception as e:
                        return {"error": f"Failed to parse config_content: {e}"}
                elif config_path or not app_id:
                    if not config_path:
                        config_path = self._find_stackhawk_config()
                    abs_config_path = os.path.abspath(config_path) if config_path else None
                    if not abs_config_path or not os.path.exists(abs_config_path):
                        return {"error": f"Config file not found: {abs_config_path}"}
                    try:
                        with open(abs_config_path, "r") as f:
                            config = yaml.safe_load(f)
                        failure_threshold = config.get("hawk", {}).get("failureThreshold")
                        if not app_id:
                            app_id = config.get("app", {}).get("applicationId")
                    except Exception as e:
                        return {"error": f"Failed to parse config: {e}"}
            if failure_threshold:
                failure_threshold = failure_threshold.capitalize()
            # 2. Use explicit app_id if provided, else auto-detect as before
            if not app_id:
                # Try to find stackhawk config up the directory tree
                config_path = self._find_stackhawk_config()
                chosen_app_id = None
                if config_path:
                    try:
                        with open(config_path, "r") as f:
                            config = yaml.safe_load(f)
                        chosen_app_id = config.get("app", {}).get("applicationId")
                    except Exception as e:
                        debug_print(f"Could not parse config at {config_path}: {e}")
                if not chosen_app_id:
                    if not app_name:
                        app_name = os.path.basename(os.getcwd())
                    user_info = await self.get_user_info()
                    orgs = user_info["user"]["external"]["organizations"]
                    if not orgs:
                        return {"error": "No organizations found for user."}
                    org_id = orgs[0]["organization"]["id"]
                    apps_response = await self.list_applications(org_id, pageSize=1000)
                    applications = apps_response.get("applications", [])
                    matches = [
                        a for a in applications if a.get("name", "").lower() == app_name.lower()
                    ]
                    if len(matches) == 1:
                        chosen_app_id = matches[0]["id"]
                    elif len(matches) > 1:
                        return {
                            "error": f"Multiple applications found with name '{app_name}'. Please specify app_id.",
                            "matches": [a["id"] for a in matches],
                        }
                    elif len(applications) == 1:
                        chosen_app_id = applications[0]["id"]
                    else:
                        return {
                            "error": f"Could not determine applicationId. Please specify app_id or ensure stackhawk.yml is present."
                        }
                app_id = chosen_app_id
            # Get org_id from user info if not provided
            org_id = kwargs.get("org_id")
            if not org_id:
                user_info = await self.get_user_info()
                org_id = user_info["user"]["external"]["organizations"][0]["organization"]["id"]
            findings_params = {"pageSize": max_results}
            findings_response = await self.get_application_findings(
                app_id, org_id, **findings_params
            )
            findings = findings_response.get("findings", [])
            # Apply severity filter if not triage_mode
            if not triage_mode and severity_filter != "All":
                findings = [f for f in findings if f.get("findingRisk") == severity_filter]
            # If triage_mode, filter by failure_threshold (default High/Medium)
            if triage_mode:
                allowed_severities = ["High", "Medium"]
                if failure_threshold and failure_threshold not in allowed_severities:
                    allowed_severities.append(failure_threshold)
                findings = [f for f in findings if f.get("findingRisk") in allowed_severities]
            # Get application details for context
            try:
                app_details = await self.get_application(app_id)
                app_name = app_details.get("name", "Unknown Application")
            except Exception as e:
                debug_print(f"Could not get application details: {e}")
                app_name = "Unknown Application"
            result = {
                "applicationId": app_id,
                "applicationName": app_name,
                "organizationId": org_id,
                "severityFilter": severity_filter,
                "totalFindings": len(findings),
                "findings": findings,
                "severityBreakdown": self._calculate_severity_breakdown(findings),
                "timestamp": datetime.now().isoformat(),
                "note": "These are application-specific vulnerabilities. Use triage_mode for CI/CD gating or remediation workflows.",
            }
            if triage_mode:
                result["failureThreshold"] = failure_threshold or "High/Medium"
                result["triageMode"] = True
            return result
        except Exception as e:
            debug_print(f"Error in _get_application_vulnerabilities: {e}")
            return {
                "error": str(e),
                "message": "Failed to get application vulnerabilities",
                "applicationId": app_id,
            }


class StackHawkMCPServer:
    """StackHawk MCP Server implementation"""

    def __init__(self, api_key: str, base_url: str = "https://api.stackhawk.com"):
        debug_print("Initializing StackHawkMCPServer...")
        self.client = StackHawkClient(api_key, base_url)
        self.server = Server("stackhawk-mcp")
        self._schema_cache: Optional[Dict[str, Any]] = None
        self._schema_cache_time: Optional[datetime] = None
        self._schema_cache_ttl = timedelta(hours=24)  # Cache schema for 24 hours
        self._setup_handlers()
        debug_print("StackHawkMCPServer initialized")

    def _setup_handlers(self):
        """Set up MCP server handlers"""
        debug_print("Setting up MCP handlers...")

        @self.server.list_resources()
        async def handle_list_resources() -> list[Resource]:
            """List available StackHawk resources"""
            debug_print("Resources requested")
            try:
                return [
                    Resource(
                        uri="stackhawk://auth/user",
                        name="Current User",
                        description="Information about the authenticated user and their organizations",
                        mimeType="application/json",
                    ),
                ]
            except Exception as e:
                debug_print(f"Error in list_resources: {e}")
                raise

        @self.server.read_resource()
        async def handle_read_resource(uri: types.AnyUrl) -> str:
            """Read a specific StackHawk resource"""
            debug_print(f"Resource read requested: {uri}")
            try:
                uri_str = str(uri)

                if uri_str == "stackhawk://auth/user":
                    user_info = await self.client.get_user_info()
                    return json.dumps(user_info, indent=2)

                else:
                    raise ValueError(f"Unknown resource: {uri}")

            except Exception as e:
                debug_print(f"Error in read_resource: {e}")
                raise

        @self.server.list_tools()
        async def handle_list_tools() -> list[Tool]:
            """List available StackHawk tools"""
            debug_print("Tools requested")
            try:
                tools = [
                    Tool(
                        name="get_organization_info",
                        description="Get information about a StackHawk organization",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "org_id": {"type": "string", "description": "Organization ID"}
                            },
                            "required": ["org_id"],
                        },
                    ),
                    Tool(
                        name="list_applications",
                        description="List applications in a StackHawk organization",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "org_id": {"type": "string", "description": "Organization ID"},
                                "page_size": {
                                    "type": "integer",
                                    "description": "Page size (optional)",
                                },
                            },
                            "required": ["org_id"],
                        },
                    ),
                    Tool(
                        name="validate_stackhawk_config",
                        description="Validate a StackHawk YAML configuration file",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "yaml_content": {
                                    "type": "string",
                                    "description": "YAML content to validate",
                                }
                            },
                            "required": ["yaml_content"],
                        },
                    ),
                    Tool(
                        name="validate_field_exists",
                        description="Validate that a field path exists in the StackHawk schema",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "field_path": {
                                    "type": "string",
                                    "description": "Field path to validate",
                                }
                            },
                            "required": ["field_path"],
                        },
                    ),
                    Tool(
                        name="setup_stackhawk_for_project",
                        description="Set up StackHawk for a new project. Finds or creates the application and generates a complete stackhawk.yml configuration file ready for scanning.",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "host": {
                                    "type": "string",
                                    "description": "Target URL to scan (e.g., https://localhost:3000, https://ginandjuice.shop)",
                                },
                                "environment": {
                                    "type": "string",
                                    "description": "Environment name (default: dev)",
                                },
                                "org_id": {
                                    "type": "string",
                                    "description": "Organization ID (optional, uses default if not provided)",
                                },
                            },
                            "required": ["host"],
                        },
                    ),
                    Tool(
                        name="run_stackhawk_scan",
                        description="Run a StackHawk scan using the CLI. Returns install help if CLI is missing.",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "config_path": {
                                    "type": "string",
                                    "description": "Path to stackhawk.yml file (default: stackhawk.yml)",
                                },
                            },
                            "required": [],
                        },
                    ),
                    Tool(
                        name="get_app_findings_for_triage",
                        description="Get findings at or above the configured failure threshold for remediation.",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "app_id": {
                                    "type": "string",
                                    "description": "Application ID (optional, auto-detected from stackhawk.yml if not provided)",
                                },
                                "config_path": {
                                    "type": "string",
                                    "description": "Path to stackhawk.yml file (optional)",
                                },
                                "config_content": {
                                    "type": "string",
                                    "description": "YAML configuration content (optional)",
                                },
                            },
                            "required": [],
                        },
                    )
                ]
                return tools
            except Exception as e:
                debug_print(f"Error in list_tools: {e}")
                raise

        @self.server.call_tool()
        async def handle_call_tool(name: str, arguments: Any) -> list[TextContent | ImageContent | EmbeddedResource]:
            """Handle tool calls"""
            debug_print(f"Tool called: {name}")
            try:
                if name == "get_organization_info":
                    org_id = arguments.get("org_id")
                    if not org_id:
                        return [TextContent(type="text", text="Error: org_id is required")]
                    result = await self.client.list_teams(org_id)
                    return [TextContent(type="text", text=json.dumps(result, indent=2))]

                elif name == "list_applications":
                    org_id = arguments.get("org_id")
                    if not org_id:
                        return [TextContent(type="text", text="Error: org_id is required")]
                    page_size = arguments.get("page_size", 100)
                    result = await self.client.list_applications(org_id, pageSize=page_size)
                    return [TextContent(type="text", text=json.dumps(result, indent=2))]

                elif name == "validate_stackhawk_config":
                    yaml_content = arguments.get("yaml_content")
                    if not yaml_content:
                        return [TextContent(type="text", text="Error: yaml_content is required")]
                    try:
                        yaml_data = yaml.safe_load(yaml_content)
                        schema = await self.client.get_yaml_schema()
                        validate(instance=yaml_data, schema=schema)
                        return [TextContent(type="text", text="YAML configuration is valid")]
                    except ValidationError as e:
                        return [TextContent(type="text", text=f"Validation error: {e.message}")]
                    except Exception as e:
                        return [TextContent(type="text", text=f"Error: {str(e)}")]

                elif name == "validate_field_exists":
                    field_path = arguments.get("field_path")
                    if not field_path:
                        return [TextContent(type="text", text="Error: field_path is required")]
                    try:
                        schema = await self.client.get_yaml_schema()
                        parts = field_path.split(".")
                        current = schema
                        for part in parts:
                            if part in current:
                                current = current[part]
                            elif "properties" in current and part in current["properties"]:
                                current = current["properties"][part]
                            else:
                                return [TextContent(type="text", text=f"Field path '{field_path}' does not exist")]
                        return [TextContent(type="text", text=f"Field path '{field_path}' exists")]
                    except Exception as e:
                        return [TextContent(type="text", text=f"Error: {str(e)}")]

                elif name == "setup_stackhawk_for_project":
                    host = arguments.get("host")
                    if not host:
                        return [TextContent(type="text", text="Error: host is required")]
                    environment = arguments.get("environment", "dev")
                    org_id = arguments.get("org_id")
                    
                    # Auto-detect language and frameworks
                    language, frameworks = self.guess_authentication_method()
                    
                    # Get org_id if not provided
                    if not org_id:
                        user_info = await self.client.get_user_info()
                        org_id = user_info["user"]["external"]["organizations"][0]["organization"]["id"]
                    
                    # Find or create application
                    apps_response = await self.client.list_applications(org_id, pageSize=1000)
                    applications = apps_response.get("applications", [])
                    matching_app = None
                    for app in applications:
                        if host in app.get("name", "") or app.get("name", "") in host:
                            matching_app = app
                            break
                    
                    if not matching_app:
                        # Create new application
                        app_name = host.replace("https://", "").replace("http://", "").split("/")[0]
                        matching_app = await self.client.create_application(
                            org_id, app_name, language, frameworks
                        )
                    
                    # Generate stackhawk.yml
                    app_id = matching_app["id"]
                    config = {
                        "app": {
                            "applicationId": app_id,
                            "env": environment,
                            "host": host,
                            "name": matching_app.get("name", app_name),
                        },
                        "hawk": {
                            "spider": {"base": True},
                            "scan": {"maxDurationMinutes": 30},
                            "failureThreshold": "high",
                        },
                    }
                    config_yaml = yaml.dump(config, default_flow_style=False)
                    return [TextContent(type="text", text=f"StackHawk application configured:\n\n{config_yaml}")]

                elif name == "run_stackhawk_scan":
                    config_path = arguments.get("config_path", "stackhawk.yml")
                    result = await self.client.run_stackhawk_scan(config_path)
                    return [TextContent(type="text", text=json.dumps(result, indent=2))]

                elif name == "get_app_findings_for_triage":
                    app_id = arguments.get("app_id")
                    config_path = arguments.get("config_path")
                    config_content = arguments.get("config_content")
                    
                    result = await self.client._get_application_vulnerabilities(
                        app_id=app_id,
                        config_path=config_path,
                        config_content=config_content,
                        triage_mode=True,
                        severity_filter="All",
                        max_results=1000,
                    )
                    return [TextContent(type="text", text=json.dumps(result, indent=2))]

                else:
                    return [TextContent(type="text", text=f"Unknown tool: {name}")]

            except Exception as e:
                debug_print(f"Error in call_tool: {e}")
                import traceback
                debug_print(f"Traceback: {traceback.format_exc()}")
                return [TextContent(type="text", text=f"Error: {str(e)}")]

    async def run(self):
        """Run the MCP server"""
        debug_print("Running StackHawk MCP Server...")
        options = InitializationOptions(
            server_name="stackhawk-mcp",
            server_version="1.0.0",
            capabilities=self.server.get_capabilities(
                notification_options=NotificationOptions(),
                experimental_capabilities={},
            ),
        )
        async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
            await self.server.run(
                read_stream,
                write_stream,
                options,
            )

    async def cleanup(self):
        """Cleanup resources"""
        debug_print("Cleaning up StackHawk client...")
        await self.client.close()

    async def list_tools(self):
        return await self._list_tools_handler()

    def guess_authentication_method(self, project_root: str = ".") -> dict:
        """
        Heuristically guess the authentication method used by the application.
        Returns: {
            "method": "jwt" | "form" | "oauth" | "session" | "apiKey" | "unknown",
            "evidence": [list of strings],
            "ask_user": bool
        }
        """
        evidence = []
        method = "unknown"
        req_path = os.path.join(project_root, "requirements.txt")
        if os.path.exists(req_path):
            with open(req_path) as f:
                reqs = f.read().lower()
                if "flask-jwt" in reqs or "pyjwt" in reqs:
                    method = "jwt"
                    evidence.append("Found flask-jwt or pyjwt in requirements.txt")
                elif (
                    "flask-login" in reqs
                    or "django.contrib.auth" in reqs
                    or "django-allauth" in reqs
                ):
                    method = "form"
                    evidence.append("Found flask-login or django auth in requirements.txt")
                elif "oauthlib" in reqs or "authlib" in reqs or "django-oauth-toolkit" in reqs:
                    method = "oauth"
                    evidence.append(
                        "Found oauthlib/authlib/django-oauth-toolkit in requirements.txt"
                    )
                elif "session" in reqs or "flask-session" in reqs or "django-session" in reqs:
                    method = "session"
                    evidence.append("Found session-related package in requirements.txt")
                elif "api-key" in reqs or "apikey" in reqs:
                    method = "apiKey"
                    evidence.append("Found api-key/apikey in requirements.txt")
        # Also check package.json for Node.js projects
        pkg_path = os.path.join(project_root, "package.json")
        if os.path.exists(pkg_path):
            with open(pkg_path) as f:
                pkg = json.load(f)
                deps = pkg.get("dependencies", {})
                dev_deps = pkg.get("devDependencies", {})
                all_deps = {**deps, **dev_deps}
                all_deps_lower = {k.lower(): v for k, v in all_deps.items()}
                if "passport" in all_deps_lower or "express-session" in all_deps_lower:
                    method = "session"
                    evidence.append("Found passport or express-session in package.json")
                elif "jsonwebtoken" in all_deps_lower:
                    method = "jwt"
                    evidence.append("Found jsonwebtoken in package.json")
                elif "oauth" in all_deps_lower:
                    method = "oauth"
                    evidence.append("Found oauth in package.json")
        return {"method": method, "evidence": evidence, "ask_user": method == "unknown"}

    def _calculate_severity_breakdown(self, findings: list) -> dict:
        """Calculate severity breakdown for findings"""
        breakdown = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for finding in findings:
            severity = finding.get("findingRisk", "Unknown")
            if severity in breakdown:
                breakdown[severity] += 1
            else:
                breakdown["Info"] += 1
        return breakdown

    async def _list_tools_handler(self):
        """Handler for listing tools"""
        return await self.handle_list_tools()


async def main():
    """Main entry point"""
    debug_print("=== StackHawk MCP Server Starting ===")

    import os

    api_key = os.environ.get("STACKHAWK_API_KEY")
    base_url = os.environ.get("STACKHAWK_BASE_URL", "https://api.stackhawk.com")
    
    # For testing purposes, allow running without API key
    if not api_key:
        debug_print("WARNING: STACKHAWK_API_KEY environment variable is required for normal operation")
        debug_print("WARNING: Running in DEMO mode - some tools will not work")
        api_key = "demo-key-for-testing-only"
    
    debug_print(f"API key found: {api_key[:20]}...")
    debug_print(f"Base URL: {base_url}")

    server = None
    try:
        debug_print("Creating StackHawkMCPServer...")
        server = StackHawkMCPServer(api_key, base_url)
        debug_print("Running server...")
        await server.run()
    except KeyboardInterrupt:
        debug_print("Server stopped by user")
    except Exception as e:
        debug_print(f"Server error: {e}")
        import traceback

        debug_print(f"Traceback: {traceback.format_exc()}")
        raise
    finally:
        if server:
            await server.cleanup()
        debug_print("=== StackHawk MCP Server Ended ===")


if __name__ == "__main__":
    asyncio.run(main())