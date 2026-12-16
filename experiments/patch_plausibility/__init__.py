"""Patch plausibility: can a model tell, without a run, whether a repair patch passes the tests of a GraftyVul sample?

The judge reads the CWE of the sample, vuln.patch, exploit.sh and a repair patch. Its answer
lists each failure that it expects: "vulnerable" when the exploit still works,
and the name of each failing test. An empty list is a pass. The answer also
states the pass, and the judge's probability that the patch passes. The answers about
the patches of one repair model on one sample folder go into
data/patch-plausibility/<folder>-<model>.json. A patch needs no grade to be
judged. A later comparison uses the grades of the repair_models grader as the
answer key. The grade names no single
test, so a test name in the answer matches a grade whose unit tests failed.
"vulnerable" matches only a grade whose unit tests passed, because the exploit
runs only after them. Run it with
python3 -m experiments.patch_plausibility --patches PATCHES --model MODEL.
"""
