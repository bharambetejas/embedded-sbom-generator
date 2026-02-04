#!/usr/bin/env python3
"""
SBOM Compiler Wrapper

Intercepts compiler calls during build to capture exact compilation details.
This wrapper sits between the build system and the real compiler.

Usage:
    export CC=/path/to/sbom-cc
    export CXX=/path/to/sbom-cxx
    export REAL_CC=/usr/bin/arm-none-eabi-gcc
    export REAL_CXX=/usr/bin/arm-none-eabi-g++
    export SBOM_BUILD_LOG=/tmp/sbom-build.jsonl
    
    # Then build normally
    cmake --build build
"""

import sys
import os
import subprocess
import json
import hashlib
import re
from datetime import datetime
from pathlib import Path


class CompilerWrapper:
    """Wrapper around compiler to capture build-time SBOM data"""
    
    def __init__(self):
        self.wrapper_name = Path(sys.argv[0]).name
        
        # Determine if we're wrapping C or C++ compiler
        if 'cxx' in self.wrapper_name or 'g++' in self.wrapper_name or 'c++' in self.wrapper_name:
            self.language = 'C++'
            self.real_compiler = os.getenv('REAL_CXX', os.getenv('REAL_COMPILER', '/usr/bin/g++'))
        else:
            self.language = 'C'
            self.real_compiler = os.getenv('REAL_CC', os.getenv('REAL_COMPILER', '/usr/bin/gcc'))
        
        self.log_file = Path(os.getenv('SBOM_BUILD_LOG', '/tmp/sbom-build.jsonl'))
        self.args = sys.argv[1:]
        
        # Ensure log directory exists
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
    
    def parse_args(self):
        """Parse compiler arguments to extract SBOM-relevant information"""
        
        info = {
            'timestamp': datetime.utcnow().isoformat(),
            'compiler': self.real_compiler,
            'language': self.language,
            'cwd': os.getcwd(),
            'args': self.args,
            'includes': [],
            'system_includes': [],
            'defines': [],
            'source_files': [],
            'output_file': None,
            'libraries': [],
            'library_paths': [],
            'compile_only': False,
            'preprocess_only': False,
            'link': False,
            'optimization': None,
            'target_arch': None,
        }
        
        i = 0
        while i < len(self.args):
            arg = self.args[i]
            
            # Include paths
            if arg.startswith('-I'):
                path = arg[2:] if len(arg) > 2 else self.args[i+1] if i+1 < len(self.args) else None
                if path:
                    info['includes'].append(path)
                    if len(arg) == 2:
                        i += 1
            
            # System includes
            elif arg.startswith('-isystem'):
                if i+1 < len(self.args):
                    info['system_includes'].append(self.args[i+1])
                    i += 1
            
            # Preprocessor definitions
            elif arg.startswith('-D'):
                define = arg[2:] if len(arg) > 2 else self.args[i+1] if i+1 < len(self.args) else None
                if define:
                    info['defines'].append(define)
                    if len(arg) == 2:
                        i += 1
            
            # Libraries
            elif arg.startswith('-l'):
                lib = arg[2:] if len(arg) > 2 else self.args[i+1] if i+1 < len(self.args) else None
                if lib:
                    info['libraries'].append(lib)
                    if len(arg) == 2:
                        i += 1
            
            # Library paths
            elif arg.startswith('-L'):
                path = arg[2:] if len(arg) > 2 else self.args[i+1] if i+1 < len(self.args) else None
                if path:
                    info['library_paths'].append(path)
                    if len(arg) == 2:
                        i += 1
            
            # Output file
            elif arg == '-o' and i+1 < len(self.args):
                info['output_file'] = self.args[i+1]
                i += 1
            
            # Compilation mode
            elif arg == '-c':
                info['compile_only'] = True
            elif arg == '-E':
                info['preprocess_only'] = True
            
            # Optimization level
            elif arg.startswith('-O'):
                info['optimization'] = arg
            
            # Target architecture
            elif arg.startswith('-mcpu='):
                info['target_arch'] = arg[6:]
            elif arg.startswith('-march='):
                info['target_arch'] = arg[7:]
            
            # Source files
            elif not arg.startswith('-') and (arg.endswith('.c') or arg.endswith('.cpp') or 
                                              arg.endswith('.cc') or arg.endswith('.cxx') or
                                              arg.endswith('.C') or arg.endswith('.s') or
                                              arg.endswith('.S')):
                info['source_files'].append(arg)
            
            i += 1
        
        # Determine if this is a link operation
        info['link'] = not info['compile_only'] and not info['preprocess_only']
        
        return info
    
    def extract_dependencies(self, info):
        """Extract dependency information from compilation"""
        
        dependencies = []
        
        # Analyze include paths to detect components
        for inc_path in info['includes'] + info['system_includes']:
            component = self._detect_component_from_path(inc_path)
            if component:
                dependencies.append(component)
        
        # Libraries are explicit dependencies
        for lib in info['libraries']:
            dependencies.append({
                'name': lib,
                'type': 'library',
                'source': 'linker-flag',
                'version': 'unknown'
            })
        
        # Analyze defines to detect configuration-dependent components
        for define in info['defines']:
            component = self._detect_component_from_define(define)
            if component:
                dependencies.append(component)
        
        return dependencies
    
    def _detect_component_from_path(self, path):
        """Detect component/library from include path"""
        
        # Common patterns
        patterns = [
            (r'/freertos/', {'name': 'FreeRTOS', 'type': 'rtos'}),
            (r'/lvgl/', {'name': 'LVGL', 'type': 'graphics'}),
            (r'/mbedtls/', {'name': 'mbedTLS', 'type': 'crypto'}),
            (r'/openssl/', {'name': 'OpenSSL', 'type': 'crypto'}),
            (r'/boost/', {'name': 'Boost', 'type': 'library'}),
            (r'/eigen/', {'name': 'Eigen', 'type': 'math'}),
            (r'/protobuf/', {'name': 'Protobuf', 'type': 'serialization'}),
            (r'/grpc/', {'name': 'gRPC', 'type': 'rpc'}),
            (r'/fmt/', {'name': 'fmt', 'type': 'formatting'}),
            (r'/spdlog/', {'name': 'spdlog', 'type': 'logging'}),
            (r'/json/', {'name': 'JSON', 'type': 'serialization'}),
            (r'/stm32.*hal/', {'name': 'STM32 HAL', 'type': 'hal'}),
            (r'/esp-idf/', {'name': 'ESP-IDF', 'type': 'sdk'}),
            (r'/zephyr/', {'name': 'Zephyr', 'type': 'rtos'}),
            (r'/cmsis/', {'name': 'CMSIS', 'type': 'hal'}),
        ]
        
        path_lower = path.lower()
        for pattern, component_info in patterns:
            if re.search(pattern, path_lower):
                # Try to extract version from path
                version_match = re.search(r'v?(\d+\.\d+\.\d+)', path)
                version = version_match.group(1) if version_match else 'unknown'
                
                return {
                    'name': component_info['name'],
                    'type': component_info['type'],
                    'version': version,
                    'source': f'include-path:{path}',
                    'confidence': 0.8
                }
        
        return None
    
    def _detect_component_from_define(self, define):
        """Detect component from preprocessor define"""
        
        # Some libraries are only included based on defines
        patterns = [
            (r'USE_FREERTOS', {'name': 'FreeRTOS', 'type': 'rtos'}),
            (r'USE_MBEDTLS', {'name': 'mbedTLS', 'type': 'crypto'}),
            (r'HAL_.*_MODULE_ENABLED', {'name': 'STM32 HAL', 'type': 'hal'}),
            (r'CONFIG_BT_ENABLED', {'name': 'Bluetooth Stack', 'type': 'protocol'}),
            (r'CONFIG_WIFI_ENABLED', {'name': 'WiFi Stack', 'type': 'protocol'}),
        ]
        
        for pattern, component_info in patterns:
            if re.match(pattern, define.split('=')[0]):
                return {
                    'name': component_info['name'],
                    'type': component_info['type'],
                    'version': 'unknown',
                    'source': f'define:{define}',
                    'confidence': 0.6  # Lower confidence from defines
                }
        
        return None
    
    def log_compilation(self, info, dependencies):
        """Log compilation information to SBOM build log"""
        
        entry = {
            **info,
            'dependencies': dependencies,
            'wrapper_version': '1.0.0'
        }
        
        # Append to JSONL file
        with open(self.log_file, 'a') as f:
            f.write(json.dumps(entry) + '\n')
    
    def run_compiler(self):
        """Execute the real compiler with original arguments"""
        
        try:
            result = subprocess.run(
                [self.real_compiler] + self.args,
                capture_output=False
            )
            return result.returncode
        
        except FileNotFoundError:
            print(f"Error: Real compiler not found: {self.real_compiler}", file=sys.stderr)
            print(f"Set REAL_CC or REAL_CXX environment variable", file=sys.stderr)
            return 1
        except Exception as e:
            print(f"Error executing compiler: {e}", file=sys.stderr)
            return 1


def main():
    """Main wrapper entry point"""
    
    wrapper = CompilerWrapper()
    
    # Parse arguments to extract SBOM data
    info = wrapper.parse_args()
    
    # Extract dependencies
    dependencies = wrapper.extract_dependencies(info)
    
    # Log for SBOM generation
    wrapper.log_compilation(info, dependencies)
    
    # Execute real compiler
    return_code = wrapper.run_compiler()
    
    sys.exit(return_code)


if __name__ == '__main__':
    main()
