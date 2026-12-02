import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src import ollama_client
from src.ollama_client import (
    InvalidResponseError,
    NonLocalHostError,
    OllamaClient,
    OllamaUnavailableError,
    PromptTooLargeError,
)


@pytest.fixture
def serve():
    """Start a fake local Ollama server. Returns (server, seen_requests)."""
    servers = []

    def start(status=200, payload=None, raw=None, delay=0.0):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers["Content-Length"])
                seen.append(json.loads(self.rfile.read(length)))
                time.sleep(delay)
                body = raw if raw is not None else json.dumps(payload or {"response": "ok"}).encode()
                try:
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass  # client already gave up (timeout test)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server, seen

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _client(server, **kwargs):
    return OllamaClient(port=server.server_address[1], **kwargs)


def test_rejects_non_local_host():
    with pytest.raises(NonLocalHostError):
        OllamaClient(host="example.com")


def test_sends_expected_request_and_returns_text(serve):
    server, seen = serve(payload={"response": "hello"})
    assert _client(server).generate("hi") == "hello"
    request = seen[0]
    assert request["model"] == "qwen2.5-coder:7b"
    assert request["prompt"] == "hi"
    assert request["stream"] is False
    assert request["options"]["temperature"] == 0


def test_rejects_oversized_prompt_without_sending(serve, monkeypatch):
    monkeypatch.setattr(ollama_client, "MAX_PROMPT_CHARS", 5)
    server, seen = serve()
    with pytest.raises(PromptTooLargeError):
        _client(server).generate("x" * 6)
    assert seen == []


def test_http_error_status_is_invalid_response(serve):
    server, _ = serve(status=500)
    with pytest.raises(InvalidResponseError):
        _client(server).generate("hi")


def test_unreadable_body_is_invalid_response(serve):
    server, _ = serve(raw=b"not json")
    with pytest.raises(InvalidResponseError):
        _client(server).generate("hi")


def test_missing_response_field_is_invalid_response(serve):
    server, _ = serve(payload={"other": 1})
    with pytest.raises(InvalidResponseError):
        _client(server).generate("hi")


def test_oversized_response_is_rejected(serve, monkeypatch):
    monkeypatch.setattr(ollama_client, "MAX_RESPONSE_BYTES", 5)
    server, _ = serve(payload={"response": "a very long answer"})
    with pytest.raises(InvalidResponseError):
        _client(server).generate("hi")


def test_unreachable_server_is_reported():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        free_port = sock.getsockname()[1]
    with pytest.raises(OllamaUnavailableError):
        OllamaClient(port=free_port).generate("hi")


def test_timeout_is_reported(serve):
    server, _ = serve(delay=0.5)
    with pytest.raises(OllamaUnavailableError):
        _client(server, timeout=0.1).generate("hi")
