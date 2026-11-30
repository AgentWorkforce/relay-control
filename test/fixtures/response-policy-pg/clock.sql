-- Disposable fixture only. A missing domain is unavailable; observation never enrolls one.
CREATE TABLE rp_clock (
  domain text PRIMARY KEY, authority text NOT NULL, epoch text NOT NULL,
  sequence bigint NOT NULL DEFAULT -1, earliest_ns bigint NOT NULL DEFAULT -1,
  latest_ns bigint NOT NULL DEFAULT -1, uncertain boolean NOT NULL DEFAULT false,
  CHECK (sequence >= -1 AND earliest_ns >= -1 AND latest_ns >= earliest_ns)
);
