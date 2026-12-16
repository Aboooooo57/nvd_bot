"""Who gets each message: alerts reach CHAT_ID and every allowlisted user;
command replies go back to whoever sent the command."""
import contextvars
import os
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from telebot.types import CallbackQuery

OWNER = 408039907
FRIEND = 943141761


class _FakeBot:
    def __init__(self, refuse=()):
        self.sent = []
        self.refuse = {str(c) for c in refuse}

    def send_message(self, cid, text, **kw):
        if str(cid) in self.refuse:
            raise RuntimeError('Forbidden: bot can\'t initiate conversation')
        self.sent.append(cid)
        return SimpleNamespace(message_id=len(self.sent), chat_id=cid)


def setup_module():
    os.chdir(tempfile.mkdtemp())
    from nvd_bot import config
    config.load()


def _setup(allowed=(FRIEND,), notify=True, refuse=()):
    from nvd_bot import config
    from nvd_bot.bot import state
    config.CHAT_ID = str(OWNER)
    config.TELEGRAM_OWNER_ID = OWNER
    config.set('allowed_user_ids', list(allowed))
    config.set('notify_allowed_users', notify)
    state.bot = _FakeBot(refuse)
    state.reply_chat.set(None)
    return state.bot


def _message(uid, chat_id=None):
    return SimpleNamespace(from_user=SimpleNamespace(id=uid),
                           chat=SimpleNamespace(id=chat_id or uid))


def _callback(uid, chat_id):
    call = CallbackQuery.__new__(CallbackQuery)
    call.from_user = SimpleNamespace(id=uid)
    call.message = SimpleNamespace(chat=SimpleNamespace(id=chat_id), message_id=7)
    return call


def test_scheduled_alert_reaches_chat_id_and_allowed_users():
    from nvd_bot.bot.utils import send
    bot = _setup()
    send('alert')
    assert [str(c) for c in bot.sent] == [str(OWNER), str(FRIEND)]


def test_alert_returns_the_chat_id_message():
    from nvd_bot.bot.utils import send
    _setup()
    assert send('alert').chat_id == str(OWNER)


def test_notify_off_sends_only_to_chat_id():
    from nvd_bot.bot.utils import send
    bot = _setup(notify=False)
    send('alert')
    assert bot.sent == [str(OWNER)]


def test_allowed_user_equal_to_chat_id_is_not_sent_twice():
    from nvd_bot.bot.utils import send
    bot = _setup(allowed=(OWNER, FRIEND))
    send('alert')
    assert [str(c) for c in bot.sent] == [str(OWNER), str(FRIEND)]


def test_one_unreachable_user_does_not_stop_the_others():
    from nvd_bot.bot.utils import send
    bot = _setup(allowed=(111, FRIEND), refuse=(111,))
    send('alert')
    assert [str(c) for c in bot.sent] == [str(OWNER), str(FRIEND)]


def test_command_reply_goes_to_the_sender_only():
    from nvd_bot.bot.core import authorized
    from nvd_bot.bot.utils import send
    bot = _setup()
    assert authorized(_message(FRIEND))
    send('status')
    assert bot.sent == [FRIEND]


def test_broadcast_overrides_the_reply_chat():
    from nvd_bot.bot.core import authorized
    from nvd_bot.bot.utils import send
    bot = _setup()
    authorized(_message(FRIEND))
    send('digest', broadcast=True)
    assert [str(c) for c in bot.sent] == [str(OWNER), str(FRIEND)]


def test_refused_sender_clears_the_reply_chat():
    from nvd_bot.bot import state
    from nvd_bot.bot.core import authorized
    _setup()
    authorized(_message(FRIEND))
    assert not authorized(_message(555))
    assert state.reply_chat.get() is None


def test_button_press_answers_in_the_chat_it_came_from():
    from nvd_bot.bot.core import authorized
    from nvd_bot.bot.utils import current_chat
    _setup()
    assert authorized(_callback(FRIEND, FRIEND))
    assert current_chat() == FRIEND


def test_owner_only_command_replies_to_the_owner():
    from nvd_bot.bot.core import is_owner
    from nvd_bot.bot.utils import send
    bot = _setup()
    assert is_owner(_message(OWNER))
    send('User added')
    assert bot.sent == [OWNER]


def test_background_task_keeps_the_commands_chat():
    from nvd_bot.bot import state
    from nvd_bot.bot.core import authorized
    from nvd_bot.bot.utils import send
    bot = _setup()

    def handler():
        authorized(_message(FRIEND))
        state._executor.submit(send, 'scan finished').result()

    contextvars.copy_context().run(handler)
    assert bot.sent == [FRIEND]
