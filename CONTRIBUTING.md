# Contributing

Issues and pull requests are welcome.

- Keep the three libraries in step: a change to the API, key format or envelope format must land in Go, Node.js and
  Python together, with tests in each.
- Run the tests before opening a pull request:
  ```bash
  (cd go && go test ./...)
  (cd node && npm ci && npm test)
  (cd python && python -m unittest test_pqc)
  ./interop/run.sh
  ```
- No new runtime dependencies without discussion. The Go library uses the standard library only.
- By contributing you agree that your contribution is licensed under the Apache License 2.0.
