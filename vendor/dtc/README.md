# Device Tree Compiler

This directory contains the sources required to build the standalone DTC
compiler from Android `platform/external/dtc` revision
`c1197f56b8f468effbbf5e79feae353c4280e2ea` (DTC 1.7.0).

The upstream source files are unchanged. Cargo builds the compiler with the
YAML front end disabled. The resulting DTC program is embedded in the toolkit
and invoked as a separate process.

See [README.license](README.license) for the upstream licensing policy and
[GPL](GPL) and [BSD-2-Clause](BSD-2-Clause) for the license texts.
