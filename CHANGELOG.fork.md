# Fork changelog

## Unreleased

- Flush buffered upgraded-stream writes when the reader becomes idle.
  This fixes WebSocket responses that can stall under TLS backpressure.
