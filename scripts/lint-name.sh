#!/bin/sh
# lint-name.sh — the old project name does not creep back outside history (D138).
#
# Scans every tracked text file (`git ls-files`, or `find` when run outside a git
# worktree such as an exported public tree) for the old name (any case).
# History paths are allowlisted; under `crates/` and `scripts/` no whole file is
# allowlisted — only the specific lines kept on purpose (the resend hash prefix
# and the upfront refusal of old env vars and header).
set -u
cd "$(dirname "$0")/.."

list_files() {
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git ls-files -z
  else
    find . -type f \
      -not -path './.git/*' \
      -not -path './target/*' \
      -not -path './node_modules/*' \
      -print0
  fi
}

list_files | perl -0 -ne '
  chomp;
  my $f = $_;
  $f =~ s{^\./}{};
  # History and status path allowlist:
  next if $f eq "implementation-notes.md"
       || $f eq "progress.md"
       || $f eq "docs/NOW.md"
       || $f =~ m{^(?:docs/planning|docs/audits|docs/design|\.scratch)/};
  next if !-f $f || -B $f;

  open my $fh, "<", $f or die "open $f: $!";
  local $/ = "\n";
  my $pat = qr/seed\Qmig\E/i;
  my $line_no = 0;
  while (my $line = <$fh>) {
    $line_no++;
    next unless $line =~ $pat;

    # Specific lines kept on purpose under crates/ and scripts/:
    next if $f eq "crates/server/src/scheduler.rs"
         && $line =~ /\Qseed\E\Qmig\E-resend:/;
    next if $f eq "crates/longship/src/main.rs"
         && $line =~ /\QSEED\E\QMIG_\E/;
    next if $f eq "crates/longship/tests/boot_guard.rs"
         && $line =~ /\QSEED\E\QMIG_\E/;
    next if $f eq "crates/server/tests/api.rs"
         && $line =~ /\QX-Seed\E\Qmig-Token\E/;

    chomp $line;
    print "$f:$line_no: $line\n";
    $bad = 1;
  }
  close $fh;
  END { exit($bad ? 1 : 0) }
' && exit 0
echo "lint-name: old project name found outside the history allowlist" >&2
exit 1
