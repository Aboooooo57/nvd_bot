"""Shared mutable state for the Telegram bot. All modules import from here."""
from __future__ import annotations
import contextvars
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

import telebot

if TYPE_CHECKING:
    from nvd_bot.repos.registry import RepoRegistry
    from nvd_bot.repos.github_client import GithubClient
    from nvd_bot.fixes.llm_client import LLMClient
    from nvd_bot.repos.git_account_store import GitAccountStore

bot: telebot.TeleBot = None
_registry: RepoRegistry = None
_gh: GithubClient = None
_llm: LLMClient = None
_git_store: GitAccountStore = None

# The chat the bot is answering right now. core.authorized() sets it at the
# start of every handler (handlers run on telebot's worker threads), _executor
# carries it into background tasks, and it stays None in scheduler threads,
# where utils.send() broadcasts to every recipient instead.
reply_chat: contextvars.ContextVar = contextvars.ContextVar('reply_chat', default=None)


class _ReplyAwareExecutor(ThreadPoolExecutor):
    """Runs each task in a copy of the submitter's context, so a slow task
    started by a command (a scan, an LLM check) answers the chat that sent
    the command rather than broadcasting."""

    def submit(self, fn, /, *args, **kwargs):
        return super().submit(contextvars.copy_context().run, fn, *args, **kwargs)


_executor = _ReplyAwareExecutor(max_workers=4)

# Set by main after init. Slot rather than import because main imports bot,
# so bot importing main would be circular.
_summary_job = None  # callable(drain: bool) -> bool

# Per-user interaction state (in-memory, non-persistent)
_awaiting_token: dict[int, dict] = {}   # uid → {provider_type, base_url}
_awaiting_url: dict[int, dict] = {}     # uid → {provider_type}
_user_repo_cache: dict[int, dict] = {}  # uid → {acc_idx, gh_page, repos, has_more}
_user_issue_ctx: dict[int, dict] = {}   # uid → {provider, owner, repo, token, gh_page}
