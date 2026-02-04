"""
Compilation Database Deep Analyzer

Performs deep analysis of compile_commands.json to extract comprehensive
dependency information including preprocessor analysis and header tracking.
"""

import json
import subprocess
import re
from pathlib import Path
from typing import List, Dict, Set, Optional
from collections import defaultdict
from dataclasses import dataclass, field

from sbom_core import Component, ComponentType, DetectionConfidence


@dataclass
class HeaderDependency:
    """Represents a header file dependency"""
    path: Path
    included_from: Optional[Path] = None
    is_system: bool = False
    line_number: int = 0


@dataclass
class CompilationUnit:
    """Represents a single compilation unit"""
    source_file: Path
    output_file: Path
    compiler: str
    compiler_args: List[str]
    include_paths: List[Path] = field(default_factory=list)
    system_includes: List[Path] = field(default_factory=list)
    defines: Dict[str, str] = field(default_factory=dict)
    headers_included: Set[Path] = field(default_factory=set)
    components_used: Set[str] = field(default_factory=set)


class CompilationDatabaseAnalyzer:
    """
    Deep analyzer for compile_commands.json
    
    Extracts comprehensive dependency information including:
    - All headers actually included (via preprocessor)
    - Component detection from paths
    - Conditional compilation dependencies
    - Transitive header dependencies
    """
    
    def __init__(self, compile_commands_path: Path, source_root: Path = None):
        self.compile_commands_path = Path(compile_commands_path)
        self.source_root = Path(source_root) if source_root else self.compile_commands_path.parent
        
        self.compilation_units = []
        self.all_headers = set()
        self.component_headers = defaultdict(set)
        self.components = {}
    
    def analyze(self) -> List[Component]:
        """Perform deep analysis of compilation database"""
        
        if not self.compile_commands_path.exists():
            raise FileNotFoundError(f"Compilation database not found: {self.compile_commands_path}")
        
        print(f"Analyzing compilation database: {self.compile_commands_path}")
        
        # Load compilation database
        with open(self.compile_commands_path) as f:
            compile_commands = json.load(f)
        
        print(f"Found {len(compile_commands)} compilation units")
        
        # Process each compilation unit
        for idx, entry in enumerate(compile_commands):
            if idx % 10 == 0 and idx > 0:
                print(f"  Processed {idx}/{len(compile_commands)} units...")
            
            unit = self._parse_compilation_entry(entry)
            if unit:
                self.compilation_units.append(unit)
                
                # Extract headers via preprocessor (expensive, sample some)
                if idx < 20 or idx % 50 == 0:  # Sample for performance
                    self._extract_headers_via_preprocessor(unit)
                
                # Detect components from include paths
                self._detect_components_from_unit(unit)
        
        print(f"Analysis complete:")
        print(f"  - Compilation units: {len(self.compilation_units)}")
        print(f"  - Unique headers: {len(self.all_headers)}")
        print(f"  - Components detected: {len(self.components)}")
        
        return list(self.components.values())
    
    def _parse_compilation_entry(self, entry: Dict) -> Optional[CompilationUnit]:
        """Parse a single compilation database entry"""
        
        try:
            # Get command line
            if 'command' in entry:
                command = entry['command']
            elif 'arguments' in entry:
                command = ' '.join(entry['arguments'])
            else:
                return None
            
            # Parse command
            args = self._split_command(command)
            if not args:
                return None
            
            compiler = args[0]
            source_file = Path(entry.get('file', ''))
            directory = Path(entry.get('directory', '.'))
            
            # Extract compilation flags
            unit = CompilationUnit(
                source_file=source_file,
                output_file=self._extract_output_file(args),
                compiler=compiler,
                compiler_args=args[1:]
            )
            
            # Parse flags
            i = 1
            while i < len(args):
                arg = args[i]
                
                # Include paths
                if arg.startswith('-I'):
                    path = arg[2:] if len(arg) > 2 else (args[i+1] if i+1 < len(args) else '')
                    if path:
                        unit.include_paths.append(Path(path))
                        if len(arg) == 2:
                            i += 1
                
                # System includes
                elif arg == '-isystem' and i+1 < len(args):
                    unit.system_includes.append(Path(args[i+1]))
                    i += 1
                
                # Defines
                elif arg.startswith('-D'):
                    define = arg[2:] if len(arg) > 2 else (args[i+1] if i+1 < len(args) else '')
                    if define and '=' in define:
                        key, value = define.split('=', 1)
                        unit.defines[key] = value
                    elif define:
                        unit.defines[define] = '1'
                    if len(arg) == 2:
                        i += 1
                
                i += 1
            
            return unit
        
        except Exception as e:
            print(f"Error parsing compilation entry: {e}")
            return None
    
    def _split_command(self, command: str) -> List[str]:
        """Split command line into arguments, handling quotes"""
        import shlex
        try:
            return shlex.split(command)
        except:
            return command.split()
    
    def _extract_output_file(self, args: List[str]) -> Path:
        """Extract output file from compiler args"""
        for i, arg in enumerate(args):
            if arg == '-o' and i+1 < len(args):
                return Path(args[i+1])
        return Path('unknown.o')
    
    def _extract_headers_via_preprocessor(self, unit: CompilationUnit):
        """Extract headers by running preprocessor with -M flag"""
        
        try:
            # Use -M to generate dependencies
            cmd = [unit.compiler, '-M'] + unit.compiler_args
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30,
                cwd=self.source_root
            )
            
            if result.returncode == 0:
                # Parse Make-style dependency output
                # Format: target: dep1 dep2 \
                #                dep3 dep4
                deps_text = result.stdout
                
                # Remove target and backslashes
                deps_text = re.sub(r'[^:]+:\s*', '', deps_text)
                deps_text = deps_text.replace('\\\n', ' ')
                
                # Split into header files
                headers = deps_text.split()
                
                for header in headers:
                    header_path = Path(header)
                    if header_path.exists():
                        unit.headers_included.add(header_path)
                        self.all_headers.add(header_path)
        
        except subprocess.TimeoutExpired:
            print(f"  Warning: Preprocessor timeout for {unit.source_file}")
        except Exception as e:
            print(f"  Warning: Failed to extract headers for {unit.source_file}: {e}")
    
    def _detect_components_from_unit(self, unit: CompilationUnit):
        """Detect components from compilation unit"""
        
        # Analyze include paths
        for inc_path in unit.include_paths + unit.system_includes:
            component = self._detect_component_from_path(inc_path)
            if component:
                unit.components_used.add(component['name'])
                
                # Add or update component
                if component['name'] not in self.components:
                    self.components[component['name']] = Component(
                        name=component['name'],
                        version=component.get('version', 'unknown'),
                        component_type=ComponentType.LIBRARY,
                        purl=component.get('purl'),
                        confidence=DetectionConfidence.MEDIUM,
                        source=f"include-path:{inc_path}",
                        properties={'include_path': str(inc_path)}
                    )
                
                # Track which headers belong to this component
                self.component_headers[component['name']].add(inc_path)
        
        # Analyze defines for component detection
        for define, value in unit.defines.items():
            component = self._detect_component_from_define(define, value)
            if component:
                unit.components_used.add(component['name'])
                
                if component['name'] not in self.components:
                    self.components[component['name']] = Component(
                        name=component['name'],
                        version=component.get('version', 'unknown'),
                        component_type=ComponentType.LIBRARY,
                        confidence=DetectionConfidence.LOW,  # Lower confidence from defines
                        source=f"define:{define}={value}"
                    )
    
    def _detect_component_from_path(self, path: Path) -> Optional[Dict]:
        """Detect component from include path"""
        
        path_str = str(path).lower()
        
        # Component detection patterns
        patterns = [
            # RTOS
            (r'freertos', 'FreeRTOS', 'rtos'),
            (r'zephyr', 'Zephyr', 'rtos'),
            (r'rt-thread', 'RT-Thread', 'rtos'),
            (r'threadx', 'ThreadX', 'rtos'),
            
            # Graphics
            (r'lvgl', 'LVGL', 'graphics'),
            (r'ugui', 'µGUI', 'graphics'),
            (r'emwin', 'emWin', 'graphics'),
            
            # Networking
            (r'lwip', 'lwIP', 'network'),
            (r'mbedtls', 'mbedTLS', 'crypto'),
            (r'wolfssl', 'wolfSSL', 'crypto'),
            (r'openssl', 'OpenSSL', 'crypto'),
            
            # Utilities
            (r'fmt[/\\\]', 'fmt', 'formatting'),
            (r'spdlog', 'spdlog', 'logging'),
            (r'json[/\\\]', 'nlohmann_json', 'serialization'),
            (r'protobuf', 'Protocol Buffers', 'serialization'),
            
            # HAL/Vendor
            (r'stm32.*hal', 'STM32 HAL', 'hal'),
            (r'stm32.*cube', 'STM32Cube', 'hal'),
            (r'esp-idf', 'ESP-IDF', 'sdk'),
            (r'nrf.*sdk', 'Nordic nRF SDK', 'sdk'),
            (r'cmsis', 'CMSIS', 'hal'),
            
            # Math
            (r'eigen', 'Eigen', 'math'),
            (r'armadillo', 'Armadillo', 'math'),
            
            # Standard libraries
            (r'boost', 'Boost', 'library'),
        ]
        
        for pattern, name, comp_type in patterns:
            if re.search(pattern, path_str):
                # Try to extract version
                version_match = re.search(r'v?(\d+\.\d+\.\d+)', path_str)
                version = version_match.group(1) if version_match else 'unknown'
                
                # Generate PURL
                purl = self._generate_purl(name, version, comp_type)
                
                return {
                    'name': name,
                    'version': version,
                    'type': comp_type,
                    'purl': purl
                }
        
        return None
    
    def _detect_component_from_define(self, define: str, value: str) -> Optional[Dict]:
        """Detect component from preprocessor define"""
        
        patterns = [
            (r'USE_FREERTOS', 'FreeRTOS', 'rtos'),
            (r'USE_HAL_DRIVER', 'STM32 HAL', 'hal'),
            (r'CONFIG_FREERTOS.*', 'FreeRTOS', 'rtos'),
            (r'CONFIG_MBEDTLS.*', 'mbedTLS', 'crypto'),
            (r'MBEDTLS_.*', 'mbedTLS', 'crypto'),
            (r'LWIP_.*', 'lwIP', 'network'),
            (r'LVGL_.*', 'LVGL', 'graphics'),
        ]
        
        for pattern, name, comp_type in patterns:
            if re.match(pattern, define):
                return {
                    'name': name,
                    'version': 'unknown',
                    'type': comp_type
                }
        
        return None
    
    def _generate_purl(self, name: str, version: str, comp_type: str) -> str:
        """Generate PURL for component"""
        
        # Map known components to package ecosystems
        package_map = {
            'fmt': 'conan',
            'spdlog': 'conan',
            'nlohmann_json': 'conan',
            'Eigen': 'conan',
            'Boost': 'conan',
        }
        
        ecosystem = package_map.get(name, 'generic')
        safe_name = name.lower().replace(' ', '-')
        
        return f"pkg:{ecosystem}/{safe_name}@{version}"
    
    def generate_dependency_graph(self) -> Dict[str, List[str]]:
        """Generate dependency graph from compilation units"""
        
        graph = defaultdict(set)
        
        # Build graph based on which source files use which components
        for unit in self.compilation_units:
            source = str(unit.source_file)
            for component in unit.components_used:
                graph[component].add(source)
        
        return {k: list(v) for k, v in graph.items()}
    
    def get_statistics(self) -> Dict:
        """Get analysis statistics"""
        
        component_usage = defaultdict(int)
        for unit in self.compilation_units:
            for comp in unit.components_used:
                component_usage[comp] += 1
        
        return {
            'total_compilation_units': len(self.compilation_units),
            'total_headers': len(self.all_headers),
            'total_components': len(self.components),
            'component_usage': dict(component_usage),
            'avg_components_per_unit': sum(len(u.components_used) for u in self.compilation_units) / max(len(self.compilation_units), 1)
        }


def main():
    """CLI entry point"""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python sbom_compdb_analyzer.py <compile_commands.json>")
        sys.exit(1)
    
    compdb_path = Path(sys.argv[1])
    source_root = Path(sys.argv[2]) if len(sys.argv) > 2 else compdb_path.parent
    
    analyzer = CompilationDatabaseAnalyzer(compdb_path, source_root)
    components = analyzer.analyze()
    
    print("\n" + "=" * 70)
    print("Analysis Results")
    print("=" * 70)
    
    stats = analyzer.get_statistics()
    print(f"\nStatistics:")
    print(f"  - Compilation units: {stats['total_compilation_units']}")
    print(f"  - Headers analyzed: {stats['total_headers']}")
    print(f"  - Components detected: {stats['total_components']}")
    print(f"  - Avg components/unit: {stats['avg_components_per_unit']:.2f}")
    
    print(f"\nComponents:")
    for comp in components:
        print(f"  - {comp.name} @ {comp.version}")
        print(f"    Type: {comp.component_type.value}")
        print(f"    Source: {comp.source}")
        if comp.purl:
            print(f"    PURL: {comp.purl}")
        usage = stats['component_usage'].get(comp.name, 0)
        print(f"    Used in: {usage} compilation units")
        print()


if __name__ == '__main__':
    main()
