from unittest.mock import AsyncMock, patch

from mcp_client import MCPClient
from rag import LocalHashEmbedder
from tests.test_helpers import AsyncDatabaseTestCase, DatabaseTestCase


class EmbedderCachingTests(DatabaseTestCase):
    def test_local_hash_embedder_reuses_cached_vectors(self):
        embedder = LocalHashEmbedder()

        with patch.object(embedder, "_tokenize", wraps=embedder._tokenize) as tokenize_mock:
            first = embedder.embed_texts(["repeat me"])
            second = embedder.embed_texts(["repeat me"])

        self.assertEqual(first, second)
        self.assertEqual(tokenize_mock.call_count, 1)


class MCPClientCachingTests(AsyncDatabaseTestCase):
    async def test_mcp_client_reuses_cached_lookup(self):
        client = MCPClient(cache_ttl_seconds=300)
        payload = '[{"id": 1, "source_ip": "203.0.113.10"}]'

        with patch("mcp_client.get_security_events_by_ip", new=AsyncMock(return_value=payload)) as mocked:
            first = await client.get_security_events_by_ip("203.0.113.10")
            second = await client.get_security_events_by_ip("203.0.113.10")

        self.assertEqual(first, second)
        self.assertEqual(mocked.await_count, 1)
