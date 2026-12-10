"""An httpx mock transport that delivers bodies the way the network does.

``httpx.MockTransport`` hands back the handler's ``Response`` as built, and a
``Response(content=...)`` or ``Response(text=...)`` reads (and decodes) its
body when it is constructed. A real transport never does that: the body
arrives unread, as sent. The UPnP readers read the raw stream so that no
decoder runs on a body they will refuse, so their tests need the network's
behaviour, not the in-memory shortcut.
"""

from __future__ import annotations

from collections.abc import Callable

import httpx


class StreamingMockTransport(httpx.MockTransport):
    """``MockTransport`` whose responses arrive unread, as the bytes sent."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        super().__init__(handler)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await super().handle_async_request(request)
        if not isinstance(response.stream, httpx.ByteStream):
            return response
        # ``response.stream`` still holds the bytes as given (a gzip body
        # stays compressed); only the pre-read copy is dropped.
        return httpx.Response(
            response.status_code,
            headers=response.headers,
            stream=response.stream,
            request=request,
        )
