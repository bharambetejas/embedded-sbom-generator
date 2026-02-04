"""
Build-Time SBOM Analyzer

Analyzes build logs captured by compiler wrapper to generate comprehensive SBOM.
"""

import json
from pathlib import Path
from typing import List, Dict, Set
from collections import defaultdict
from dataclasses import dataclass, field

from sbom_core import (
    Component, ComponentType, DetectionConfidence,
    DetectionResult, BuildSystemInfo, CompilerInfo
)


@dataclass
class BuildTimeComponent:
    """Component detected during build time"""
    name: str
    version: str = "unknown"
    component_type: str = "library"
    source_files: Set[str] = field(default_factory=set)
    include_paths: Set[str] = field(default_factory=set)
    defines: Set[str] = field(default_factory=set)
    compile_count: int = 0
    link_count: int = 0
    detection_source: str = ""
    confidence: float = 0.0


class BuildTimeAnalyzer:
    """
    Analyze build-time logs to extract comprehensive SBOM
    
    This analyzer processes logs from the compiler wrapper to determine
    what was ACTUALLY compiled and linked, not just what was declared.
    """
    
    def __init__(self, build_log_path: Path):
        self.build_log_path = Path(build_log_path)
        self.components = {}
        self.compilation_units = []
        self.link_operations = []
        self.compilers_used = set()
        self.target_archs = set()
        self.defines_used = defaultdict(set)
    
    def analyze(self) -> DetectionResult:
        """Analyze build log and generate detection result"""
        
        if not self.build_log_path.exists():
            raise FileNotFoundError(f"Build log not found: {self.build_log_path}")
        
        print(f"Analyzing build-time log: {self.build_log_path}")
        
        # Parse JSONL log file
        with open(self.build_log_path) as f:
            for line_num, line in enumerate(f, 1):
                try:
                    entry = json.loads(line)
                    self._process_log_entry(entry)
                except json.JSONDecodeError as e:
                    print(f"Warning: Invalid JSON at line {line_num}: {e}")
                    continue
        
        # Analyze collected data
        self._analyze_components()
        self._analyze_compilation_patterns()
        
        # Build detection result
        result = self._build_detection_result()
        
        print(f"Build-time analysis complete:")
        print(f"  - Compilation units: {len(self.compilation_units)}")
        print(f"  - Link operations: {len(self.link_operations)}")
        print(f"  - Components detected: {len(self.components)}")
        print(f"  - Compilers used: {len(self.compilers_used)}")
        
        return result
    
    def _process_log_entry(self, entry: Dict):
        """Process a single log entry from compiler wrapper"""
        
        # Track compiler usage
        if 'compiler' in entry:
            self.compilers_used.add(entry['compiler'])
        
        # Track target architecture
        if 'target_arch' in entry and entry['target_arch']:
            self.target_archs.add(entry['target_arch'])
        
        # Track defines (important for conditional compilation)
        for define in entry.get('defines', []):
            define_name = define.split('=')[0]
            self.defines_used[define_name].add(define)
        
        # Classify operation type
        if entry.get('link', False):
            self.link_operations.append(entry)
            self._process_link_operation(entry)
        elif entry.get('compile_only', False):
            self.compilation_units.append(entry)
            self._process_compilation(entry)
        elif entry.get('preprocess_only', False):
            # Preprocessing might reveal dependencies
            self._process_preprocessing(entry)
    
    def _process_compilation(self, entry: Dict):
        """Process compilation operation"""
        
        # Extract components from dependencies
        for dep in entry.get('dependencies', []):
            name = dep.get('name')
            if not name:
                continue
            
            if name not in self.components:
                self.components[name] = BuildTimeComponent(
                    name=name,
                    version=dep.get('version', 'unknown'),
                    component_type=dep.get('type', 'library'),
                    detection_source=dep.get('source', 'build-time'),
                    confidence=dep.get('confidence', 0.7)
                )
            
            # Update component information
            comp = self.components[name]
            comp.compile_count += 1
            
            # Track source files that use this component
            for src in entry.get('source_files', []):
                comp.source_files.add(src)
            
            # Track include paths
            for inc in entry.get('includes', []):
                comp.include_paths.add(inc)
            
            # Track relevant defines
            for define in entry.get('defines', []):
                comp.defines.add(define)
    
    def _process_link_operation(self, entry: Dict):
        """Process link operation"""
        
        # Libraries explicitly linked are high-confidence dependencies
        for lib in entry.get('libraries', []):
            if lib not in self.components:
                self.components[lib] = BuildTimeComponent(
                    name=lib,
                    component_type='library',
                    detection_source='linker-flag',
                    confidence=0.9  # High confidence from linker
                )
            
            self.components[lib].link_count += 1
        
        # Process dependencies found during link
        for dep in entry.get('dependencies', []):
            name = dep.get('name')
            if name in self.components:
                self.components[name].link_count += 1
    
    def _process_preprocessing(self, entry: Dict):
        """Process preprocessing operation"""
        # Could analyze preprocessor output to find conditional includes
        pass
    
    def _analyze_components(self):
        """Analyze component data to improve accuracy"""
        
        for name, comp in self.components.items():
            # Boost confidence for components used in many files
            if comp.compile_count > 5:
                comp.confidence = min(comp.confidence + 0.1, 1.0)
            
            # Boost confidence for components explicitly linked
            if comp.link_count > 0:
                comp.confidence = min(comp.confidence + 0.15, 1.0)
            
            # Try to infer version from paths
            if comp.version == 'unknown':
                comp.version = self._infer_version_from_paths(comp.include_paths)
    
    def _analyze_compilation_patterns(self):
        """Analyze patterns in compilation to detect implicit dependencies"""
        
        # Group source files by component usage
        component_files = defaultdict(set)
        for comp in self.components.values():
            for src in comp.source_files:
                component_files[src].add(comp.name)
        
        # Detect co-occurrence patterns (components often used together)
        # This can help identify transitive dependencies
        pass
    
    def _infer_version_from_paths(self, paths: Set[str]) -> str:
        """Try to infer version from include paths"""
        import re
        
        for path in paths:
            # Look for version patterns like v1.2.3 or 1.2.3
            match = re.search(r'v?(\d+\.\d+\.\d+)', path)
            if match:
                return match.group(1)
        
        return 'unknown'
    
    def _build_detection_result(self) -> DetectionResult:
        """Build final detection result"""
        
        result = DetectionResult()
        
        # Determine primary compiler
        if self.compilers_used:
            primary_compiler = list(self.compilers_used)[0]
            compiler_name = Path(primary_compiler).name
            
            # Try to get version
            import subprocess
            try:
                version_output = subprocess.run(
                    [primary_compiler, '--version'],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                
                # Parse version from output
                import re
                match = re.search(r'(\d+\.\d+\.\d+)', version_output.stdout)
                version = match.group(1) if match else 'unknown'
                
                result.compiler = CompilerInfo(
                    name=compiler_name,
                    version=version,
                    path=Path(primary_compiler),
                    target_arch=list(self.target_archs)[0] if self.target_archs else None,
                    confidence=DetectionConfidence.HIGH
                )
            except Exception:
                pass
        
        # Convert BuildTimeComponents to Components
        for name, build_comp in self.components.items():
            # Map component type
            comp_type_map = {
                'library': ComponentType.LIBRARY,
                'rtos': ComponentType.OPERATING_SYSTEM,
                'hal': ComponentType.LIBRARY,
                'sdk': ComponentType.FRAMEWORK,
                'crypto': ComponentType.LIBRARY,
                'graphics': ComponentType.LIBRARY,
            }
            
            component_type = comp_type_map.get(build_comp.component_type, ComponentType.LIBRARY)
            
            # Determine confidence level
            if build_comp.confidence >= 0.8:
                confidence = DetectionConfidence.HIGH
            elif build_comp.confidence >= 0.5:
                confidence = DetectionConfidence.MEDIUM
            else:
                confidence = DetectionConfidence.LOW
            
            # Generate PURL
            purl = self._generate_purl(build_comp)
            
            component = Component(
                name=name,
                version=build_comp.version,
                component_type=component_type,
                purl=purl,
                confidence=confidence,
                source=build_comp.detection_source,
                properties={
                    'compile_count': build_comp.compile_count,
                    'link_count': build_comp.link_count,
                    'source_files_count': len(build_comp.source_files),
                    'include_paths': list(build_comp.include_paths)[:5],  # First 5
                    'defines': list(build_comp.defines)[:10]  # First 10
                }
            )
            
            result.components.append(component)
        
        # Add compiler as a component
        if result.compiler:
            compiler_component = Component(
                name=result.compiler.name,
                version=result.compiler.version,
                component_type=ComponentType.COMPILER,
                purl=f"pkg:generic/{result.compiler.name}@{result.compiler.version}",
                confidence=DetectionConfidence.HIGH,
                source='build-time-detection'
            )
            result.components.insert(0, compiler_component)
        
        # Set metadata
        result.metadata = {
            'detection_mode': 'build-time',
            'compilation_units': len(self.compilation_units),
            'link_operations': len(self.link_operations),
            'compilers': list(self.compilers_used),
            'target_architectures': list(self.target_archs),
            'total_components': len(result.components)
        }
        
        return result
    
    def _generate_purl(self, build_comp: BuildTimeComponent) -> str:
        """Generate PURL for build-time component"""
        
        # Try to detect package manager from source
        if 'conan' in build_comp.detection_source:
            return f"pkg:conan/{build_comp.name}@{build_comp.version}"
        elif 'vcpkg' in build_comp.detection_source:
            return f"pkg:vcpkg/{build_comp.name}@{build_comp.version}"
        elif 'git' in build_comp.detection_source.lower():
            return f"pkg:github/unknown/{build_comp.name}@{build_comp.version}"
        else:
            return f"pkg:generic/{build_comp.name}@{build_comp.version}"
    
    def generate_report(self) -> str:
        """Generate human-readable analysis report"""
        
        report = []
        report.append("=" * 70)
        report.append("Build-Time SBOM Analysis Report")
        report.append("=" * 70)
        report.append("")
        
        report.append(f"Build Log: {self.build_log_path}")
        report.append(f"Compilation Units: {len(self.compilation_units)}")
        report.append(f"Link Operations: {len(self.link_operations)}")
        report.append("")
        
        if self.compilers_used:
            report.append("Compilers Used:")
            for compiler in self.compilers_used:
                report.append(f"  - {compiler}")
            report.append("")
        
        if self.target_archs:
            report.append("Target Architectures:")
            for arch in self.target_archs:
                report.append(f"  - {arch}")
            report.append("")
        
        report.append(f"Components Detected: {len(self.components)}")
        report.append("")
        
        # Sort components by confidence and usage
        sorted_components = sorted(
            self.components.values(),
            key=lambda c: (c.confidence, c.compile_count + c.link_count),
            reverse=True
        )
        
        for comp in sorted_components:
            report.append(f"  {comp.name} @ {comp.version}")
            report.append(f"    Type: {comp.component_type}")
            report.append(f"    Confidence: {comp.confidence:.2f}")
            report.append(f"    Used in {comp.compile_count} compilation units")
            if comp.link_count > 0:
                report.append(f"    Linked {comp.link_count} times")
            report.append(f"    Source: {comp.detection_source}")
            report.append("")
        
        # Top defines used
        if self.defines_used:
            report.append("Top Preprocessor Defines:")
            sorted_defines = sorted(
                self.defines_used.items(),
                key=lambda x: len(x[1]),
                reverse=True
            )[:10]
            
            for define, values in sorted_defines:
                report.append(f"  - {define} ({len(values)} variants)")
            report.append("")
        
        report.append("=" * 70)
        
        return "\n".join(report)


def analyze_build_log(build_log_path: Path, output_path: Path = None):
    """Convenience function to analyze build log and generate SBOM"""
    
    analyzer = BuildTimeAnalyzer(build_log_path)
    result = analyzer.analyze()
    
    # Print report
    print(analyzer.generate_report())
    
    # Generate SBOM if output path specified
    if output_path:
        from sbom_generators import CycloneDXGenerator
        gen = CycloneDXGenerator(result)
        gen.save(output_path)
        print(f"\nSBOM saved to: {output_path}")
    
    return result


if __name__ == '__main__':
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python sbom_build_analyzer.py <build-log.jsonl> [output.json]")
        sys.exit(1)
    
    build_log = Path(sys.argv[1])
    output = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    
    analyze_build_log(build_log, output)
