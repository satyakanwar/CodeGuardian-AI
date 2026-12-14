"""Compatibility re-export: the workspace library now lives in codeguardian.common.workspace (shared by both MCP servers)."""
from codeguardian.common.workspace import *  # noqa: F401,F403
from codeguardian.common.workspace import _SAFE_GIT_OPTS, WorkspaceError, WorkspaceManager, _git_env  # noqa: F401
