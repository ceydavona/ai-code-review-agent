"""Minimal client for a local Ollama server. Localhost only."""

import http.client
import json
from dataclasses import dataclass

DEFAULT_MODEL = "qwen2.5-coder:7b"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 11434
TIMEOUT_SECONDS = 120.0
MAX_PROMPT_CHARS = 6000
MAX_RESPONSE_BYTES = 200_000
MAX_NEW_TOKENS = 512
SEED = 0
_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class OllamaError(Exception):
    """Base class for all client errors."""


class NonLocalHostError(OllamaError):
    """The client only talks to the local machine."""


class PromptTooLargeError(OllamaError):
    """Prompt is longer than MAX_PROMPT_CHARS."""


class OllamaUnavailableError(OllamaError):
    """Server is not reachable or did not answer in time."""


class InvalidResponseError(OllamaError):
    """Server answered with an error, an oversized or an unreadable body."""


@dataclass(frozen=True)
class OllamaClient:
    """Sends one prompt to a local model and returns its text answer."""

    model: str = DEFAULT_MODEL
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    timeout: float = TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        if self.host not in _LOCAL_HOSTS:
            raise NonLocalHostError

    def generate(self, prompt: str) -> str:
        if len(prompt) > MAX_PROMPT_CHARS:
            raise PromptTooLargeError
        body = json.dumps(
            {
                "model": self.model,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "temperature": 0,
                    "seed": SEED,
                    "num_predict": MAX_NEW_TOKENS,
                },
            }
        ).encode("utf-8")

        connection = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            connection.request(
                "POST",
                "/api/generate",
                body=body,
                headers={"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise OllamaUnavailableError from exc
        finally:
            connection.close()

        if response.status != 200 or len(raw) > MAX_RESPONSE_BYTES:
            raise InvalidResponseError
        try:
            text = json.loads(raw)["response"]
        except (ValueError, KeyError, TypeError) as exc:
            raise InvalidResponseError from exc
        if not isinstance(text, str):
            raise InvalidResponseError
        return text
