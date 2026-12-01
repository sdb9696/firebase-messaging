"""The tests for the Ring platform."""

import asyncio
from base64 import standard_b64encode, urlsafe_b64decode, urlsafe_b64encode

import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.serialization import load_der_private_key
from http_ece import encrypt

from firebase_messaging import FcmPushClient, FcmPushClientConfig, FcmRegisterConfig
from firebase_messaging.fcmpushclient import (
    FcmPushClientRunState,
    MissingHeaderParameterError,
    _header_param,
)
from firebase_messaging.proto.mcs_pb2 import (
    Close,
    DataMessageStanza,
    HeartbeatAck,
    HeartbeatPing,
    IqStanza,
    LoginRequest,
)
from tests.conftest import load_fixture_as_dict, load_fixture_as_msg


async def test_register():
    pr = FcmPushClient(
        None, FcmRegisterConfig("project-1234", "bar", "foobar", "foobar"), None
    )
    await pr.checkin_or_register()


async def test_login(logged_in_push_client, fake_mcs_endpoint, mocker, caplog):
    await logged_in_push_client(None, None)
    await asyncio.sleep(0.1)

    assert (
        len([record for record in caplog.records if record.levelname == "ERROR"]) == 0
    )
    assert "Successfully logged in to MCS endpoint" in [
        record.message for record in caplog.records if record.levelname == "INFO"
    ]


async def test_data_message_receive(
    logged_in_push_client, fake_mcs_endpoint, mocker, caplog
):
    notification = None
    persistent_id = None
    callback_obj = None
    cb_loop = None

    def on_msg(ntf, psid, obj=None):
        nonlocal notification
        nonlocal persistent_id
        nonlocal callback_obj
        nonlocal cb_loop
        notification = ntf
        persistent_id = psid
        callback_obj = obj
        cb_loop = asyncio.get_running_loop()

    credentials = load_fixture_as_dict("credentials.json")
    obj = "Foobar"

    await logged_in_push_client(on_msg, credentials, callback_obj=obj)

    dms = load_fixture_as_msg("data_message_stanza.json", DataMessageStanza)
    await fake_mcs_endpoint.put_message(dms)
    msg = await fake_mcs_endpoint.get_message()
    assert isinstance(msg, IqStanza)
    await asyncio.sleep(0.1)
    assert (
        len([record for record in caplog.records if record.levelname == "ERROR"]) == 0
    )

    assert notification == {"foo": "bar"}
    assert persistent_id == dms.persistent_id
    assert obj == callback_obj


async def test_connection_reset(logged_in_push_client, fake_mcs_endpoint, mocker):
    # ConnectionResetError, TimeoutError, SSLError
    pr = await logged_in_push_client(
        None, None, abort_on_sequential_error_count=3, reset_interval=0.1
    )

    reset_spy = mocker.spy(pr, "_reset")

    await fake_mcs_endpoint.put_error(ConnectionResetError())

    await asyncio.sleep(0.1)
    assert reset_spy.call_count == 1

    msg = await fake_mcs_endpoint.get_message()
    assert isinstance(msg, LoginRequest)


async def test_listen_wait_for_reset_timeout(
    logged_in_push_client, fake_mcs_endpoint, caplog
):
    pr = await logged_in_push_client(None, None, max_wait_in_listen_for_reset=2)
    await asyncio.sleep(0.1)

    pr.run_state = FcmPushClientRunState.RESETTING
    await fake_mcs_endpoint.put_error(ConnectionResetError())

    await asyncio.sleep(2.5)
    assert any(
        "Listen gave up waiting for reset to succeed after 2s" in record.message
        for record in caplog.records
        if record.levelname == "WARNING"
    )


async def test_listen_wait_for_reset_success(
    logged_in_push_client, fake_mcs_endpoint, caplog
):
    pr = await logged_in_push_client(None, None)
    await asyncio.sleep(0.1)

    pr.run_state = FcmPushClientRunState.RESETTING
    await fake_mcs_endpoint.put_error(ConnectionResetError())

    await asyncio.sleep(0.2)
    pr.run_state = FcmPushClientRunState.STARTED

    await asyncio.sleep(1.3)
    assert any(
        "Listen waited 1s for reset to succeed" in record.message
        for record in caplog.records
        if record.levelname == "DEBUG"
    )
    assert (
        len([record for record in caplog.records if record.levelname == "WARNING"]) == 0
    )


@pytest.mark.parametrize("error_count", [1, 2, 3, 6])
async def test_terminate(
    logged_in_push_client, fake_mcs_endpoint, mocker, error_count, caplog
):
    pr = await logged_in_push_client(
        None, None, abort_on_sequential_error_count=error_count, reset_interval=0
    )

    reset_spy = mocker.spy(pr, "_reset")
    term_spy = mocker.spy(pr, "_terminate")

    for i in range(1, error_count + 1):
        await fake_mcs_endpoint.put_error(ConnectionResetError())

        await asyncio.sleep(0.1)
        # client should reset while it gets errors < abort_on_sequential_error_count then it should terminate
        if i < error_count:
            assert reset_spy.call_count == i
            assert term_spy.call_count == 0
            msg = await fake_mcs_endpoint.get_message()
            assert isinstance(msg, LoginRequest)
        else:
            assert reset_spy.call_count == i - 1
            assert term_spy.call_count == 1


async def test_heartbeat_receive(logged_in_push_client, fake_mcs_endpoint, caplog):
    await logged_in_push_client(None, None)

    ping = load_fixture_as_msg("heartbeat_ping.json", HeartbeatPing)
    await fake_mcs_endpoint.put_message(ping)

    msg = await fake_mcs_endpoint.get_message()
    assert isinstance(msg, HeartbeatAck)

    assert (
        len([record for record in caplog.records if record.levelname == "ERROR"]) == 0
    )


async def test_heartbeat_send(logged_in_push_client, fake_mcs_endpoint, mocker, caplog):
    pr: FcmPushClient = await logged_in_push_client(None, None)

    ack = load_fixture_as_msg("heartbeat_ack.json", HeartbeatAck)
    await pr._send_heartbeat()

    ping_msg = await fake_mcs_endpoint.get_message()

    await fake_mcs_endpoint.put_message(ack)
    await asyncio.sleep(0.1)
    assert isinstance(ping_msg, HeartbeatPing)

    assert (
        len(
            [
                record.message
                for record in caplog.records
                if record.levelname == "DEBUG"
                and "Received heartbeat ack" in record.message
            ]
        )
        == 1
    )


async def test_decrypt():
    def get_app_data_by_key(msg, key):
        for x in msg.app_data:
            if x.key == key:
                return x.value

    def set_app_data_by_key(msg, key, value):
        for x in msg.app_data:
            if x.key == key:
                x.value = value

    dms = load_fixture_as_msg("data_message_stanza.json", DataMessageStanza)
    credentials = load_fixture_as_dict("credentials.json")
    raw_data = b'{ "foo" : "bar" }'
    salt_str = get_app_data_by_key(dms, "encryption")[5:]
    salt = urlsafe_b64decode(salt_str.encode("ascii"))

    # Random key pair
    sender_pub = "BAGEFtID7WlmwzQ9pbjdRYAhfPe7Z8lA3ZGIPUh0SE3ikoY2PIrWUP0rmhpE4Kl8ImgMUDjKWrz0WmtLxORIHuw"

    sender_pri_der = urlsafe_b64decode(
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgwSUpDfIqdJG3XVkn7t1GExHuW3gsqD4-J525w-rnCIihRANCAAQBhBbSA-1pZsM0PaW43UWAIXz3u2fJQN2RiD1IdEhN4pKGNjyK1lD9K5oaROCpfCJoDFA4ylq89FprS8TkSB7s".encode(
            "ascii"
        )
        + b"========"
    )
    sender_privkey = load_der_private_key(
        sender_pri_der, password=None, backend=default_backend()
    )

    sender_sec = urlsafe_b64decode(
        credentials["keys"]["secret"].encode("ascii") + b"========"
    )
    receiver_pub_key = urlsafe_b64decode(
        credentials["keys"]["public"].encode("ascii") + b"="
    )
    raw_data_encrypted = encrypt(
        raw_data,
        salt=salt,
        private_key=sender_privkey,
        dh=receiver_pub_key,
        version="aesgcm",
        auth_secret=sender_sec,
    )

    set_app_data_by_key(dms, "crypto-key", "dh=" + sender_pub)

    raw_data_decrypted = FcmPushClient._decrypt_raw_data(
        credentials, sender_pub + "=", salt_str, raw_data_encrypted
    )

    assert raw_data_decrypted == raw_data


SENDER_PUB = "BAGEFtID7WlmwzQ9pbjdRYAhfPe7Z8lA3ZGIPUh0SE3ikoY2PIrWUP0rmhpE4Kl8ImgMUDjKWrz0WmtLxORIHuw"
SENDER_PRI = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgwSUpDfIqdJG3XVkn7t1GExHuW3gsqD4-J525w-rnCIihRANCAAQBhBbSA-1pZsM0PaW43UWAIXz3u2fJQN2RiD1IdEhN4pKGNjyK1lD9K5oaROCpfCJoDFA4ylq89FprS8TkSB7s"


def _set_app_data(msg, key, value):
    for x in msg.app_data:
        if x.key == key:
            x.value = value


def _encrypted_message(crypto_key, encryption, salt, raw_data, credentials):
    """Build a data message encrypted with the fixture keys."""
    dms = load_fixture_as_msg("data_message_stanza.json", DataMessageStanza)
    sender_privkey = load_der_private_key(
        urlsafe_b64decode(SENDER_PRI.encode("ascii") + b"========"),
        password=None,
        backend=default_backend(),
    )
    dms.raw_data = encrypt(
        raw_data,
        salt=salt,
        private_key=sender_privkey,
        dh=urlsafe_b64decode(credentials["keys"]["public"].encode("ascii") + b"="),
        version="aesgcm",
        auth_secret=urlsafe_b64decode(
            credentials["keys"]["secret"].encode("ascii") + b"========"
        ),
    )
    _set_app_data(dms, "crypto-key", crypto_key)
    _set_app_data(dms, "encryption", encryption)
    return dms


@pytest.mark.parametrize(
    ("header", "name", "expected"),
    [
        ("dh=AAA", "dh", "AAA"),
        ("dh=AAA;p256ecdsa=BBB", "dh", "AAA"),
        ("p256ecdsa=BBB; dh=AAA", "dh", "AAA"),
        ("keyid=p256dh,dh=AAA", "dh", "AAA"),
        ("salt=SSS==;rs=4096", "salt", "SSS=="),
        ("dh = AAA", "dh", "AAA"),
        ("p256ecdsa = BBB ; dh\t=\tAAA", "dh", "AAA"),
        ("DH=AAA", "dh", "AAA"),
        ("Salt=SSS==;RS=4096", "salt", "SSS=="),
        ('dh="AAA"', "dh", "AAA"),
        ('p256ecdsa="BBB";dh = " AAA "', "dh", "AAA"),
        ('salt="SSS==";rs=4096', "salt", "SSS=="),
        ("dh=AAA;p256ecdsa=BBB", "p256ecdsa", "BBB"),
    ],
)
def test_header_param(header, name, expected):
    assert _header_param(header, name) == expected


@pytest.mark.parametrize("header", ["p256ecdsa=BBB", "", "dhx=AAA"])
def test_header_param_missing(header):
    with pytest.raises(MissingHeaderParameterError, match="dh="):
        _header_param(header, "dh")


async def test_data_message_with_multi_segment_headers():
    credentials = load_fixture_as_dict("credentials.json")
    salt = b"0123456789abcdef"
    salt_str = urlsafe_b64encode(salt).decode("ascii").rstrip("=")
    dms = _encrypted_message(
        f"dh={SENDER_PUB};p256ecdsa={SENDER_PUB}",
        f"salt={salt_str};rs=4096",
        salt,
        b'{ "foo" : "bar" }',
        credentials,
    )
    received = []
    pr = FcmPushClient(
        lambda ntf, psid, obj=None: received.append(ntf),
        FcmRegisterConfig("project-1234", "bar", "foobar", "foobar"),
        credentials,
    )
    pr._handle_data_message(dms)

    assert received == [{"foo": "bar"}]


async def test_undecryptable_data_message_is_acked(caplog):
    credentials = load_fixture_as_dict("credentials.json")
    dms = load_fixture_as_msg("data_message_stanza.json", DataMessageStanza)
    _set_app_data(dms, "crypto-key", "dh=notakey")
    pr = FcmPushClient(
        None,
        FcmRegisterConfig("project-1234", "bar", "foobar", "foobar"),
        credentials,
        config=FcmPushClientConfig(send_selective_acknowledgements=False),
    )
    await pr._handle_message(dms)

    assert dms.persistent_id in pr.persistent_ids
    assert "Dropping data message" in caplog.text


@pytest.mark.parametrize(
    ("crypto_key", "encryption"),
    [
        ("p256ecdsa=BBB", "salt=SSS"),
        ("dh=AAA", "rs=4096"),
        ("p256ecdsa=BBB", "rs=4096"),
    ],
)
@pytest.mark.parametrize("selective_acks", [False, True])
async def test_missing_dh_or_salt_is_acked_with_one_warning(
    crypto_key, encryption, selective_acks, caplog, mocker
):
    credentials = load_fixture_as_dict("credentials.json")
    dms = load_fixture_as_msg("data_message_stanza.json", DataMessageStanza)
    _set_app_data(dms, "crypto-key", crypto_key)
    _set_app_data(dms, "encryption", encryption)
    pr = FcmPushClient(
        None,
        FcmRegisterConfig("project-1234", "bar", "foobar", "foobar"),
        credentials,
        config=FcmPushClientConfig(
            send_selective_acknowledgements=selective_acks, log_warn_limit=1
        ),
    )
    send_ack = mocker.patch.object(pr, "_send_selective_ack")
    await pr._handle_message(dms)
    await pr._handle_message(dms)

    assert pr.persistent_ids == [dms.persistent_id] * 2
    assert send_ack.await_count == (2 if selective_acks else 0)
    warnings = [
        r for r in caplog.records if "without encryption parameters" in r.message
    ]
    assert len(warnings) == 1
    assert "Dropping data message" not in caplog.text


async def test_data_message_with_quoted_headers():
    credentials = load_fixture_as_dict("credentials.json")
    salt = b"0123456789abcdef"
    salt_str = urlsafe_b64encode(salt).decode("ascii").rstrip("=")
    dms = _encrypted_message(
        f'p256ecdsa="{SENDER_PUB}";dh="{SENDER_PUB}"',
        f'rs=4096;salt="{salt_str}"',
        salt,
        b'{ "foo" : "bar" }',
        credentials,
    )
    received = []
    pr = FcmPushClient(
        lambda ntf, psid, obj=None: received.append(ntf),
        FcmRegisterConfig("project-1234", "bar", "foobar", "foobar"),
        credentials,
    )
    pr._handle_data_message(dms)

    assert received == [{"foo": "bar"}]
