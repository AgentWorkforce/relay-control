This fixture is captured output, not a handwritten startup response. It was generated from AgentWorkforce/relay-app commit `809d04e2c4894b17a7eba5d8b920a5ea23c663ee`, with its Cargo-locked relay core `540954bf0c45fe51f082f8bbac78fecfb48d06c4`.

The test-only patch executes the real `Identities::sync_desktop_identities` (`sync_payload` and `native::identities`), then calls the public `Outbound::handle` routes for `GET /setup/status` and `POST /codex/stop-hook` with `SessionStart`. It starts an isolated fixture Relay socket and supplies an exact-thread session directory, fake Cloud transport, local delivery settings and initial stored registrations. The producer uses legacy `native_session_identity=1` capability without `codex_active_sender`, so the displayed alias is not synced. The actual emitted link address remains the original.

The capture contains the sync request, returned session status and unchanged `hookSpecificOutput`, excluding runtime receipt metadata. The join command is extracted from the handler's returned `additionalContext`; the harness does not assemble preamble arguments or call its formatter directly. Temporary socket paths in the response come from the isolated producer run.

Reproduce in an isolated checkout of that Desktop commit. Apply the pinned test-only patch with `git apply --unidiff-zero /absolute/path/to/capture-producer.patch`, then run:

```sh
RELAY_STARTUP_FIXTURE_OUT=/absolute/external/job/handoff.json \
  cargo test --locked --manifest-path desktop-core/Cargo.toml --lib \
  startup_handoff_contract_original_before_unsynced_alias -- --nocapture
```

Keep Cargo outputs and temporary directories on the external job volume. No Desktop application source change is shipped by this PR; the patch is a reproducible capture harness. Its credentials are synthetic fixture strings.

To run the full producer-to-consumer chain, set `CONTROL_STARTUP_CAPTURE` to that freshly generated JSON and run `node --import tsx --test test/mcp-desktop-startup-handoff.test.ts` from Control. Without that variable the regular Node test uses the committed capture; it does not rebuild Desktop in Control CI. Relaycast token proofs use the independently recorded original registration, and Control verifies the produced sync against it.

The consumer test syncs the exact captured request through Control HTTP, extracts the exact startup argument, passes it unchanged to real `join_relay`, and verifies canonical binding plus owner-question attribution. It also checks that the unsynced display alias and a missing canonical registration fail closed. This positive handoff contract already works on the original Control implementation; it is coverage of the actual startup boundary, not a claim that an arbitrary unsynced `link_address` now becomes trustworthy.

This does not run a real macOS provider process, attest a live native chat, or reproduce the reported staging/prod incident. Native spawns deliberately excluded by Desktop's sync are a separate contract; their address must not be made linkable by name or marker heuristics.
