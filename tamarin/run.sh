#!/bin/zsh
# usage: ./run.sh [seconds]   (default 600 per file)
cd "${0:A:h}"; t=${1:-600}
for f in readmark_threshold.spthy readmark_gate.spthy; do
  perl -e 'alarm shift; exec @ARGV' $t tamarin-prover --prove $f > ${f%.spthy}.out 2>&1
  echo "exit=$? $f"; sed -n '/summary of summaries/,$p' ${f%.spthy}.out | grep -E "\(.*\):"
done
