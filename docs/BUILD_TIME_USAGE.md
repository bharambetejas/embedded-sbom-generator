# Build-Time SBOM Generation - Complete Usage Guide

## Overview

This guide covers all three modes of SBOM generation:
1. **Static Mode** - Pre-build analysis (fast, 60-70% accurate)
2. **Build-Time Mode** - Analysis during compilation (accurate, 90-95%)
3. **Hybrid Mode** - Combined approach (comprehensive, 95%+ accurate)

---

## Quick Start

### Mode 1: Static Analysis (Fastest)

```bash
# Basic usage - analyzes project structure without building
sbom-generator /path/to/project -o sbom.json

# Verbose output
sbom-generator /path/to/project -o sbom.json -v

# Both SPDX and CycloneDX formats
sbom-generator /path/to/project -o sbom --format both
```

**When to use:** 
- Quick SBOM generation
- CI/CD where build is separate
- Pre-build dependency check

**Limitations:**
- Misses conditional dependencies
- May not detect all components
- Cannot verify what's actually compiled

---

## Mode 2: Build-Time Analysis (Most Accurate)

### Setup: Compiler Wrapper

**Step 1: Install Compiler Wrapper**

```bash
# Copy wrapper scripts
cp sbom-generator/src/sbom_compiler_wrapper.py /usr/local/bin/sbom-cc
chmod +x /usr/local/bin/sbom-cc

# Create C++ wrapper symlink
ln -s /usr/local/bin/sbom-cc /usr/local/bin/sbom-cxx
```

**Step 2: Configure Environment**

```bash
# Set wrapper as compiler
export CC=/usr/local/bin/sbom-cc
export CXX=/usr/local/bin/sbom-cxx

# Point to real compiler
export REAL_CC=/usr/bin/arm-none-eabi-gcc
export REAL_CXX=/usr/bin/arm-none-eabi-g++

# Set log location
export SBOM_BUILD_LOG=$PWD/build/sbom-build.jsonl
```

**Step 3: Build Normally**

```bash
# CMake projects
cmake -B build -DCMAKE_C_COMPILER=$CC -DCMAKE_CXX_COMPILER=$CXX
cmake --build build

# Make projects
make CC=$CC CXX=$CXX

# Ninja
ninja
```

**Step 4: Generate SBOM**

```bash
# Generate from captured build log
sbom-generator /path/to/project \
    --mode build-time \
    --build-log build/sbom-build.jsonl \
    -o sbom.json
```

### Examples by Build System

#### CMake Example

```bash
#!/bin/bash
# build-with-sbom.sh

# Setup
export CC=/usr/local/bin/sbom-cc
export CXX=/usr/local/bin/sbom-cxx
export REAL_CC=/usr/bin/arm-none-eabi-gcc
export REAL_CXX=/usr/bin/arm-none-eabi-g++
export SBOM_BUILD_LOG=$PWD/build/sbom-build.jsonl

# Clean previous log
rm -f $SBOM_BUILD_LOG

# Build
cmake -B build \
    -DCMAKE_C_COMPILER=$CC \
    -DCMAKE_CXX_COMPILER=$CXX \
    -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build build

# Generate SBOM
sbom-generator . \
    --mode build-time \
    --build-log build/sbom-build.jsonl \
    --compile-commands build/compile_commands.json \
    -o sbom.json
```

#### PlatformIO Example

```bash
#!/bin/bash
# PlatformIO with SBOM tracking

export CC=/usr/local/bin/sbom-cc
export CXX=/usr/local/bin/sbom-cxx
export REAL_CC=$(which gcc)
export REAL_CXX=$(which g++)
export SBOM_BUILD_LOG=$PWD/.pio/sbom-build.jsonl

# Build
pio run

# Generate SBOM
sbom-generator . \
    --mode build-time \
    --build-log .pio/sbom-build.jsonl \
    -o sbom.json
```

#### Bazel Example

```bash
# Bazel uses --action_env to pass environment
bazel build //target:main \
    --action_env=CC=/usr/local/bin/sbom-cc \
    --action_env=CXX=/usr/local/bin/sbom-cxx \
    --action_env=REAL_CC=/usr/bin/gcc \
    --action_env=REAL_CXX=/usr/bin/g++ \
    --action_env=SBOM_BUILD_LOG=$PWD/bazel-sbom.jsonl

sbom-generator . \
    --mode build-time \
    --build-log bazel-sbom.jsonl \
    -o sbom.json
```

---

## Mode 3: Hybrid Analysis (Recommended for Production)

Combines static analysis, build-time capture, and compilation database parsing.

```bash
# Full hybrid analysis
sbom-generator /path/to/project \
    --mode hybrid \
    --build-log build/sbom-build.jsonl \
    --compile-commands build/compile_commands.json \
    -o sbom \
    --format both \
    --verbose
```

**Workflow:**

1. **Static Analysis** - Quick scan for known dependencies
2. **Build-Time Analysis** - Parse compiler wrapper logs
3. **Compilation Database** - Deep header analysis
4. **Merge Results** - Combine with confidence scoring

**Output:**

```
======================================================================
Embedded C++ SBOM Generator v1.0.0 (hybrid mode)
======================================================================

Running hybrid analysis (static + build-time)...

→ Phase 1: Static Analysis
Analyzing project: /path/to/project
→ Detecting build system...
  Found: cmake (confidence: 0.9)
→ Detecting compiler...
  Found: arm-none-eabi-gcc 10.3.1
→ Detecting dependencies...
  Found 12 dependencies

→ Phase 2: Build-Time Analysis
Analyzing build-time log: build/sbom-build.jsonl
Build-time analysis complete:
  - Compilation units: 45
  - Link operations: 1
  - Components detected: 8

→ Phase 3: Compilation Database Analysis
Analyzing compilation database: build/compile_commands.json
Found 45 compilation units
Analysis complete:
  - Components detected: 15

→ Merging Results...
Merged: 18 unique components (5 confirmed by multiple sources)

======================================================================
Detection Summary
======================================================================
Build System: cmake
Compiler: arm-none-eabi-gcc 10.3.1
Components Detected: 18
Detection Mode: hybrid
Sources: static, build-time, compilation-database
```

---

## Advanced Features

### 1. Compilation Database Deep Analysis

If you have `compile_commands.json`, run deep analysis separately:

```bash
# Generate compilation database
cmake -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON

# Deep analysis
python sbom_compdb_analyzer.py build/compile_commands.json
```

**This extracts:**
- Every header file included
- Preprocessor conditions
- Actual compiler flags used
- Component usage statistics

### 2. Build Log Analysis Only

If you already have a build log:

```bash
# Analyze existing build log
python sbom_build_analyzer.py build/sbom-build.jsonl sbom.json
```

### 3. CI/CD Integration

#### GitHub Actions

```yaml
name: Generate SBOM

on: [push]

jobs:
  sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Setup SBOM Tools
        run: |
          pip install -r sbom-generator/requirements.txt
          cp sbom-generator/src/sbom_compiler_wrapper.py /usr/local/bin/sbom-cc
          chmod +x /usr/local/bin/sbom-cc
          ln -s /usr/local/bin/sbom-cc /usr/local/bin/sbom-cxx
      
      - name: Configure Build
        run: |
          export CC=/usr/local/bin/sbom-cc
          export CXX=/usr/local/bin/sbom-cxx
          export REAL_CC=$(which gcc)
          export REAL_CXX=$(which g++)
          export SBOM_BUILD_LOG=$PWD/build/sbom-build.jsonl
          
          cmake -B build \
            -DCMAKE_C_COMPILER=$CC \
            -DCMAKE_CXX_COMPILER=$CXX \
            -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
      
      - name: Build
        run: cmake --build build
      
      - name: Generate SBOM
        run: |
          python sbom-generator/src/sbom_generator.py . \
            --mode hybrid \
            --build-log build/sbom-build.jsonl \
            --compile-commands build/compile_commands.json \
            -o sbom.json
      
      - name: Upload SBOM
        uses: actions/upload-artifact@v3
        with:
          name: sbom
          path: sbom.json
```

#### GitLab CI

```yaml
sbom-generation:
  stage: build
  script:
    # Setup
    - pip install -r sbom-generator/requirements.txt
    - cp sbom-generator/src/sbom_compiler_wrapper.py /usr/local/bin/sbom-cc
    - chmod +x /usr/local/bin/sbom-cc
    - ln -s /usr/local/bin/sbom-cc /usr/local/bin/sbom-cxx
    
    # Configure
    - export CC=/usr/local/bin/sbom-cc
    - export CXX=/usr/local/bin/sbom-cxx
    - export REAL_CC=$(which arm-none-eabi-gcc)
    - export REAL_CXX=$(which arm-none-eabi-g++)
    - export SBOM_BUILD_LOG=$PWD/build/sbom-build.jsonl
    
    # Build
    - cmake -B build -DCMAKE_C_COMPILER=$CC -DCMAKE_CXX_COMPILER=$CXX
    - cmake --build build
    
    # Generate SBOM
    - python sbom-generator/src/sbom_generator.py .
        --mode hybrid
        --build-log build/sbom-build.jsonl
        --compile-commands build/compile_commands.json
        -o sbom.json
  
  artifacts:
    paths:
      - sbom.json
```

---

## Compiler Wrapper Details

### How It Works

The compiler wrapper (`sbom_compiler_wrapper.py`) intercepts every compiler invocation:

1. **Captures** compilation details:
   - Source files being compiled
   - Include paths (-I)
   - Defines (-D)
   - Libraries (-l)
   - Compiler flags

2. **Detects** components from:
   - Include paths (e.g., `/usr/include/freertos` → FreeRTOS)
   - Defines (e.g., `USE_MBEDTLS` → mbedTLS)
   - Library flags (e.g., `-lcrypto` → OpenSSL)

3. **Logs** to JSONL file

4. **Forwards** to real compiler transparently

### Supported Compilers

- ✅ GCC (all variants)
- ✅ Clang/LLVM
- ✅ arm-none-eabi-gcc
- ✅ avr-gcc
- ✅ xtensa-gcc (ESP32)
- ✅ riscv-gcc
- ⚠️ Proprietary compilers (may need adjustment)

### Performance Impact

- **Overhead:** <1% build time increase
- **Logging:** ~100KB per 1000 compilation units
- **Memory:** Negligible (streamed to disk)

---

## Troubleshooting

### Problem: Wrapper Not Being Called

**Symptoms:** Build log is empty or not created

**Solutions:**

```bash
# Verify wrapper is executable
ls -la /usr/local/bin/sbom-cc

# Check environment
echo $CC
echo $REAL_CC

# Test wrapper directly
/usr/local/bin/sbom-cc --version
# Should call real compiler and show version
```

### Problem: Real Compiler Not Found

**Symptoms:** Error: Real compiler not found

**Solutions:**

```bash
# Find real compiler
which arm-none-eabi-gcc

# Set explicitly
export REAL_CC=/usr/bin/arm-none-eabi-gcc

# Or use absolute path in wrapper
```

### Problem: Permission Denied on Log File

**Symptoms:** Cannot write to SBOM_BUILD_LOG

**Solutions:**

```bash
# Ensure directory exists
mkdir -p build

# Check permissions
ls -la build/

# Use temp directory
export SBOM_BUILD_LOG=/tmp/sbom-build.jsonl
```

### Problem: Components Not Detected

**Symptoms:** SBOM has few components

**Possible causes:**

1. **Vendored libraries** - No include paths
   - Solution: Add explicit `-I` flags

2. **Header-only libraries** - Not linked
   - Solution: Will be detected from includes in hybrid mode

3. **Generated code** - Created during build
   - Solution: Analyze after first build

---

## Best Practices

### 1. Use Hybrid Mode for Production

```bash
# Always use hybrid mode for release SBOMs
sbom-generator . --mode hybrid -o sbom.json
```

### 2. Enable Compilation Database

```cmake
# In CMakeLists.txt
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
```

### 3. Clean Builds for Accuracy

```bash
# Clean before SBOM generation
rm -rf build/
cmake -B build ...
```

### 4. Version Everything

```bash
# Tag releases
git tag v1.0.0

# Include in SBOM
sbom-generator . --version $(git describe --tags) -o sbom.json
```

### 5. Automate in CI

- Generate SBOM on every build
- Store as build artifact
- Track changes over time

---

## Comparison of Modes

| Aspect | Static | Build-Time | Hybrid |
|--------|--------|------------|--------|
| **Speed** | ⚡ Fast (< 2s) | 🐢 Slow (build time) | 🐢 Slow (build time) |
| **Accuracy** | ⚠️ 60-70% | ✅ 90-95% | ✅ 95%+ |
| **Setup** | None | Wrapper | Wrapper |
| **Build Impact** | None | <1% overhead | <1% overhead |
| **Detects Conditional** | ❌ No | ✅ Yes | ✅ Yes |
| **Header Analysis** | ❌ No | ⚠️ Limited | ✅ Full |
| **Production Ready** | ⚠️ Preview | ✅ Yes | ✅ Recommended |

---

## Next Steps

1. **Start Simple**: Try static mode first
2. **Add Wrapper**: Set up build-time capture
3. **Go Hybrid**: Use all detection methods
4. **Automate**: Integrate into CI/CD
5. **Validate**: Check NTIA compliance
6. **Monitor**: Track dependency changes

For more information, see:
- [Architecture Documentation](docs/build-time-integration-architecture.md)
- [Phase 2 Implementation Details](docs/phase2-technical-implementation.md)
- [Main README](README.md)
