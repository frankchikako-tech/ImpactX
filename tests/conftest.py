"""Shared fixtures. All data created in tests is synthetic (example.test domains)."""

import pytest
from django.test import Client


@pytest.fixture
def client() -> Client:
    return Client()
