# GraftyVul artifacts

This repository holds the artifacts for the Euro S&P 2027 submission "GraftyVul: Synthesising Insecure Programs Through Vulnerability Grafting". It contains the GraftyVul samples synthesised from open-source vulnerability datasets, with the scripts that build each target program, run its feature tests and run its exploit. Every sample is a deliberately vulnerable program, so run it only inside the provided environment and never expose it to a public network.

## Contents

The `samples/` directory holds one directory per sample, each with its graft, feature tests and exploit.
