#!/bin/zsh
# usage: ./run.sh [seconds]   (default 600 per file / per lemma)
# Base models are proved whole. The fix model is proved one lemma per run
# (whole file does not finish in reasonable time); outputs go to out/.
cd "${0:A:h}"; t=${1:-600}
for f in readmark_threshold.spthy readmark_gate.spthy; do
  perl -e 'alarm shift; exec @ARGV' $t tamarin-prover --prove $f > ${f%.spthy}.out 2>&1
  echo "exit=$? $f"; sed -n '/summary of summaries/,$p' ${f%.spthy}.out | grep -E "\(.*\):"
done
f=readmark_threshold_fix.spthy; mkdir -p out
for l in $(grep -oE '^lemma [A-Za-z0-9_]+' $f | awk '{print $2}'); do
  o=out/${f%.spthy}__$l.out
  perl -e 'alarm shift; exec @ARGV' $t tamarin-prover --prove=$l $f > $o 2>&1
  echo "exit=$? $(grep -E "^  $l \(" $o || echo "$l: timeout")"
done
