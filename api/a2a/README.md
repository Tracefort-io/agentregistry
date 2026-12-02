# A2A protocol definition

`v1/a2a.proto` is the A2A protocol's normative definition (package
`lf.a2a.v1`), copied unmodified from the A2A specification:

- repository: <https://github.com/a2aproject/A2A>, file `specification/a2a.proto`
- release: v1.0.1; copied at commit `34a8c6aa`, where the file was last changed
  by `cfc9d34b` (2026-07-21, a comment on `AgentInterface.url`)

The specification makes the proto "the single authoritative normative
definition of all protocol data objects", and says derived forms "MUST be
regenerated from the proto" (specification §1.4). The Go types in
`pkg/a2a/v1` are generated from it with `make gen-a2a`; `buf.lock` pins the
googleapis dependency to the commit the specification pins.

To update: copy the new `a2a.proto` and `buf.lock` from the specification,
run `make gen-a2a`, and update the commit above.
