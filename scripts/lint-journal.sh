#!/bin/sh
# lint-journal.sh — the journal names no future send time (D127, decision 5).
#
# The process log (journal) is plain text on the StartOS drive, which the master password does
# not protect. A `tracing` call (`tracing::info!(` or a bare `info!(`, `warn!(`, `debug!(`,
# `error!(`, `trace!(`, `event!(`) that names a send window's time (`opens_at`, `closes_at`,
# `not_before`, `not_after`, with any prefix such as `first_opens_at`) would tell a reader of
# the drive when the next sends leave. This check fails on any such call, including one that
# spans several lines. It reads field names only: string literals are blanked first, so a time
# formatted into the message text is left to code review.
set -u
cd "$(dirname "$0")/.."

find crates -name '*.rs' -not -path '*/target/*' -print0 | xargs -0 perl -0777 -ne '
  my $src = $_;
  while ($src =~ /((?<![\w:])(?:\w+::)*(?:trace|debug|info|warn|error|event)!\s*(\((?:[^()"]++|"(?:[^"\\]|\\.)*"|(?2))*\)))/gs) {
    my ($call, $at) = ($1, $-[1]);
    (my $fields = $call) =~ s/"(?:[^"\\]|\\.)*"/""/gs;
    if ($fields =~ /(\w*(?:opens_at|closes_at|not_before|not_after))\b/) {
      my $line = 1 + (substr($src, 0, $at) =~ tr/\n//);
      print "$ARGV:$line: journal names a future send time ($1)\n";
      $bad = 1;
    }
  }
  END { exit($bad ? 1 : 0) }
' && exit 0
echo "lint-journal: a tracing call above names a send window time; log counts, ids and deltas instead" >&2
exit 1
