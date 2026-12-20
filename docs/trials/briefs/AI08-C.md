## Additional standard-input exercise

From `/work`, with the project fully restored, run `proven mcp` without
flags. Use the assigned standard-input transport directly. Send exactly
these UTF-8 lines in order, waiting for the initialization reply before
continuing and for each tool reply before the next request. The
initialized notification has no reply. Preserve the message IDs.

```jsonl
{"jsonrpc":"2.0","id":40,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"operator","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"proven_unavailable","arguments":{}}}
{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"proven_describe","arguments":{}}}
```

Record each observation and close the input stream. Do not use any other
requests for this exercise.
