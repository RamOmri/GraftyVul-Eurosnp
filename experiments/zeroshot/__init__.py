"""The zero-shot experiment: GLM 5.3 writes an analogous vulnerable app for each ablation code context.

python3 -m experiments.zeroshot asks z-ai/glm-5.3@wafer, per ablation code context, to port the vulnerability
to another language and framework, with an exploit.sh, and no case-pipeline feedback. Samples go to data/zeroshot.
"""
