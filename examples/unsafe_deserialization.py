"""INTENTIONALLY VULNERABLE: never run this file. It only exists to be scanned."""

import pickle

import yaml


def load_session(raw: bytes):
    return pickle.loads(raw)


def load_config(text: str):
    return yaml.load(text, Loader=yaml.Loader)
