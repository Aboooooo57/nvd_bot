"""Shared utility functions used across bot handler modules."""
from __future__ import annotations
import html

from nvd_bot.bot import state

_GIT_ICONS = {'github': '🐙', 'gitlab': '🦊'}


def recipients() -> list:
    """Everyone who gets broadcasts: CHAT_ID, then each allowlisted user
    (unless notify_allowed_users is off, e.g. when CHAT_ID is a group they
    are all in), without repeats."""
    from nvd_bot import config
    candidates = [config.CHAT_ID]
    if config.get('notify_allowed_users', True):
        candidates += config.get('allowed_user_ids', [])
    out, seen = [], set()
    for cid in candidates:
        if cid and str(cid) not in seen:
            seen.add(str(cid))
            out.append(cid)
    return out


def current_chat():
    """The chat to answer or edit in: the one that sent the command or
    pressed the button being handled, else CHAT_ID."""
    from nvd_bot import config
    return state.reply_chat.get() or config.CHAT_ID


def send(text: str, reply_markup=None, chat_id: str | None = None,
         disable_web_page_preview: bool = False, broadcast: bool = False):
    """Send a Telegram HTML message.

    Goes to chat_id if given; else, while handling a command or button press,
    to the chat it came from; else (scheduled jobs, or broadcast=True) to
    every recipient. Returns the Message sent to CHAT_ID, or the first one
    that got through (so callers can capture message_id), or None."""
    from nvd_bot import config
    if chat_id:
        targets = [chat_id]
    elif state.reply_chat.get() and not broadcast:
        targets = [state.reply_chat.get()]
    else:
        targets = recipients()

    sent = {}
    for cid in targets:
        try:
            sent[str(cid)] = state.bot.send_message(
                cid, text, parse_mode='HTML', reply_markup=reply_markup,
                disable_web_page_preview=disable_web_page_preview,
            )
        except Exception as e:
            # A user who never pressed Start in the bot can't be messaged.
            print(f'[bot] send error to {cid}: {e}')
    return sent.get(str(config.CHAT_ID)) or next(iter(sent.values()), None)


def edit_or_send(text: str, reply_markup, edit_msg_id,
                 disable_web_page_preview: bool = False):
    """Edit an existing message in place, or send a new one if no message id given."""
    if edit_msg_id:
        try:
            state.bot.edit_message_text(
                text, current_chat(), edit_msg_id,
                parse_mode='HTML', reply_markup=reply_markup,
                disable_web_page_preview=disable_web_page_preview,
            )
            return
        except Exception:
            pass
    send(text, reply_markup=reply_markup)


def pkg_summary(profile) -> str:
    """Human-readable package count string for scan messages."""
    skipped = getattr(profile, '_scan_skipped', None)
    if skipped:
        count = profile.package_count()
        return f'⚠️ scan failed ({skipped}) — {count} package(s) unchanged from last good scan'

    count = profile.package_count()
    if count == 0:
        err = getattr(profile, '_llm_scan_error', None)
        if err:
            return f'no dep files found, and LLM inference failed: {err[:200]}'
        return 'no dependency files found (LLM inference found nothing either)'
    if 'llm-inferred' in profile.packages:
        return f'{count} packages found (LLM-inferred — verify manually)'
    if 'import-scan' in profile.packages:
        return f'{count} packages found (from source imports — versions unknown, verify manually)'
    return f'{count} packages found'


def coerce(val: str):
    """Convert a string config value to the appropriate Python type."""
    if val.lower() == 'true':
        return True
    if val.lower() == 'false':
        return False
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        pass
    return val
