"""
Embedded C++ SBOM Generator - Core Architecture

This module provides the base classes and detection pipeline for generating
NTIA-compliant SBOMs for embedded C++ projects.
"""

import os
import json
import hashlib
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Set, Any
from pathlib import Path
from enum import Enum
import re


class DetectionConfidence(Enum):
    """Confidence levels for detection results"""
    HIGH = 0.9
    MEDIUM = 0.6
    LOW = 0.3
    UNKNOWN = 0.0


class ComponentType(Enum):
    """Types of components in SBOM"""
    APPLICATION = "application"
    LIBRARY = "library"
    FRAMEWORK = "framework"
    COMPILER = "compiler"
    BUILD_TOOL = "build-tool"
    OPERATING_SYSTEM = "operating-system"
    FIRMWARE = "firmware"


@dataclass
class Component:
    """Represents a software component in the SBOM"""
    name: str
    version: str
    component_type: ComponentType
    purl: Optional[str] = None
    supplier: Optional[str] = None
    license: Optional[str] = None
    hash_sha256: Optional[str] = None
    confidence: DetectionConfidence = DetectionConfidence.MEDIUM
    source: Optional[str] = None  # Where this component was detected
    dependencies: List[str] = field(default_factory=list)
    properties: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert component to dictionary representation"""
        return {
            "name": self.name,
            "version": self.version,
            "type": self.component_type.value,
            "purl": self.purl,
            "supplier": self.supplier,
            "license": self.license,
            "hash": self.hash_sha256,
            "confidence": self.confidence.value,
            "source": self.source,
            "dependencies": self.dependencies,
            "properties": self.properties
        }


@dataclass
class BuildSystemInfo:
    """Information about detected build system"""
    name: str
    version: Optional[str] = None
    build_files: List[Path] = field(default_factory=list)
    confidence: DetectionConfidence = DetectionConfidence.MEDIUM
    properties: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CompilerInfo:
    """Information about detected compiler"""
    name: str
    version: str
    path: Path
    target_arch: Optional[str] = None
    predefined_macros: Dict[str, str] = field(default_factory=dict)
    confidence: DetectionConfidence = DetectionConfidence.HIGH


@dataclass
class DetectionResult:
    """Results from detection pipeline"""
    build_system: Optional[BuildSystemInfo] = None
    compiler: Optional[CompilerInfo] = None
    components: List[Component] = field(default_factory=list)
    root_component: Optional[Component] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class BaseDetector(ABC):
    """Base class for all detectors"""
    
    def __init__(self, project_root: Path):
        self.project_root = Path(project_root).resolve()
        self.cache: Dict[str, Any] = {}
    
    @abstractmethod
    def detect(self) -> bool:
        """
        Check if this detector can handle the project
        Returns True if detection is successful
        """
        pass
    
    @abstractmethod
    def get_confidence(self) -> DetectionConfidence:
        """Return confidence level of detection"""
        pass
    
    def file_exists(self, *paths: str) -> bool:
        """Check if file exists relative to project root"""
        return (self.project_root / Path(*paths)).exists()
    
    def find_files(self, pattern: str, max_depth: int = 5) -> List[Path]:
        """Find files matching pattern up to max_depth"""
        results = []
        for root, dirs, files in os.walk(self.project_root):
            depth = len(Path(root).relative_to(self.project_root).parts)
            if depth > max_depth:
                continue
            for file in files:
                if self._matches_pattern(file, pattern):
                    results.append(Path(root) / file)
        return results
    
    def _matches_pattern(self, filename: str, pattern: str) -> bool:
        """Simple pattern matching for filenames"""
        return re.match(pattern.replace('*', '.*'), filename) is not None
    
    def read_file(self, path: Path) -> Optional[str]:
        """Safely read file contents"""
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        except Exception as e:
            print(f"Error reading {path}: {e}")
            return None
    
    def compute_hash(self, path: Path) -> Optional[str]:
        """Compute SHA256 hash of file"""
        try:
            sha256 = hashlib.sha256()
            with open(path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except Exception as e:
            print(f"Error hashing {path}: {e}")
            return None


class BuildSystemDetector(BaseDetector):
    """Detect build system being used"""
    
    BUILD_SYSTEM_PATTERNS = {
        'cmake': ['CMakeLists.txt', '*.cmake'],
        'make': ['Makefile', 'makefile', 'GNUmakefile'],
        'ninja': ['build.ninja', '.ninja_log'],
        'meson': ['meson.build'],
        'bazel': ['BUILD', 'BUILD.bazel', 'WORKSPACE'],
        'platformio': ['platformio.ini'],
        'esp-idf': ['sdkconfig', 'CMakeLists.txt'],
        'zephyr': ['prj.conf', 'CMakeLists.txt'],
        'arduino': ['*.ino'],
        'keil': ['*.uvprojx', '*.uvproj'],
        'iar': ['*.ewp', '*.eww'],
    }
    
    def detect(self) -> Optional[BuildSystemInfo]:
        """Detect build system"""
        detected = []
        
        for build_sys, patterns in self.BUILD_SYSTEM_PATTERNS.items():
            for pattern in patterns:
                files = self.find_files(pattern, max_depth=3)
                if files:
                    confidence = DetectionConfidence.HIGH if len(files) > 1 else DetectionConfidence.MEDIUM
                    detected.append(BuildSystemInfo(
                        name=build_sys,
                        build_files=files,
                        confidence=confidence
                    ))
                    break
        
        # Return highest confidence detection
        if detected:
            detected.sort(key=lambda x: x.confidence.value, reverse=True)
            return detected[0]
        
        return None
    
    def get_confidence(self) -> DetectionConfidence:
        result = self.detect()
        return result.confidence if result else DetectionConfidence.UNKNOWN


class CompilerDetector(BaseDetector):
    """Detect compiler and toolchain information"""
    
    COMPILER_PATTERNS = {
        'gcc': r'gcc.*version\s+([\d.]+)',
        'arm-none-eabi-gcc': r'arm-none-eabi-gcc.*\(.*\)\s+([\d.]+)',
        'clang': r'clang version\s+([\d.]+)',
        'avr-gcc': r'avr-gcc.*version\s+([\d.]+)',
        'riscv-gcc': r'riscv.*gcc.*version\s+([\d.]+)',
        'xtensa-gcc': r'xtensa.*gcc.*version\s+([\d.]+)',
    }
    
    def detect(self) -> Optional[CompilerInfo]:
        """Detect compiler from various sources"""
        
        # Method 1: Check for compilation database
        compdb = self._check_compilation_database()
        if compdb:
            return compdb
        
        # Method 2: Check CMake cache
        cmake_compiler = self._check_cmake_cache()
        if cmake_compiler:
            return cmake_compiler
        
        # Method 3: Check environment variables
        env_compiler = self._check_environment()
        if env_compiler:
            return env_compiler
        
        return None
    
    def _check_compilation_database(self) -> Optional[CompilerInfo]:
        """Check compile_commands.json for compiler info"""
        compdb_path = self.project_root / 'compile_commands.json'
        if not compdb_path.exists():
            return None
        
        try:
            with open(compdb_path) as f:
                data = json.load(f)
                if data and len(data) > 0:
                    command = data[0].get('command', '')
                    compiler_path = command.split()[0] if command else None
                    
                    if compiler_path:
                        return self._get_compiler_info(Path(compiler_path))
        except Exception as e:
            print(f"Error parsing compilation database: {e}")
        
        return None
    
    def _check_cmake_cache(self) -> Optional[CompilerInfo]:
        """Check CMakeCache.txt for compiler info"""
        cache_path = self.project_root / 'build' / 'CMakeCache.txt'
        if not cache_path.exists():
            cache_path = self.project_root / 'CMakeCache.txt'
        
        if not cache_path.exists():
            return None
        
        content = self.read_file(cache_path)
        if not content:
            return None
        
        # Look for CMAKE_CXX_COMPILER or CMAKE_C_COMPILER
        for line in content.split('\n'):
            if 'CMAKE_CXX_COMPILER:FILEPATH=' in line or 'CMAKE_C_COMPILER:FILEPATH=' in line:
                compiler_path = line.split('=', 1)[1].strip()
                return self._get_compiler_info(Path(compiler_path))
        
        return None
    
    def _check_environment(self) -> Optional[CompilerInfo]:
        """Check common environment variables for compiler"""
        for var in ['CXX', 'CC', 'GCC', 'CLANG']:
            compiler = os.getenv(var)
            if compiler:
                return self._get_compiler_info(Path(compiler))
        
        return None
    
    def _get_compiler_info(self, compiler_path: Path) -> Optional[CompilerInfo]:
        """Get detailed compiler information"""
        try:
            # Run compiler --version
            result = subprocess.run(
                [str(compiler_path), '--version'],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            if result.returncode == 0:
                version_output = result.stdout
                
                # Parse version
                compiler_name = compiler_path.name
                version = None
                
                for pattern_name, pattern in self.COMPILER_PATTERNS.items():
                    if pattern_name in compiler_name.lower():
                        match = re.search(pattern, version_output)
                        if match:
                            version = match.group(1)
                            compiler_name = pattern_name
                            break
                
                if not version:
                    # Generic version extraction
                    match = re.search(r'version\s+([\d.]+)', version_output)
                    if match:
                        version = match.group(1)
                
                if version:
                    # Get predefined macros
                    macros = self._get_predefined_macros(compiler_path)
                    
                    # Determine target architecture
                    target_arch = self._determine_target_arch(compiler_name, macros)
                    
                    return CompilerInfo(
                        name=compiler_name,
                        version=version,
                        path=compiler_path,
                        target_arch=target_arch,
                        predefined_macros=macros,
                        confidence=DetectionConfidence.HIGH
                    )
        
        except Exception as e:
            print(f"Error getting compiler info: {e}")
        
        return None
    
    def _get_predefined_macros(self, compiler_path: Path) -> Dict[str, str]:
        """Get compiler predefined macros"""
        try:
            result = subprocess.run(
                ['echo', '|', str(compiler_path), '-dM', '-E', '-'],
                capture_output=True,
                text=True,
                timeout=5,
                shell=True
            )
            
            macros = {}
            for line in result.stdout.split('\n'):
                if line.startswith('#define'):
                    parts = line.split(None, 2)
                    if len(parts) >= 2:
                        macro_name = parts[1]
                        macro_value = parts[2] if len(parts) > 2 else ''
                        macros[macro_name] = macro_value
            
            return macros
        except Exception:
            return {}
    
    def _determine_target_arch(self, compiler_name: str, macros: Dict[str, str]) -> Optional[str]:
        """Determine target architecture from compiler and macros"""
        
        # Check compiler name first
        if 'arm' in compiler_name.lower():
            if '__ARM_ARCH_7M__' in macros or '__ARM_ARCH_7EM__' in macros:
                return 'arm-cortex-m4'
            elif '__ARM_ARCH_6M__' in macros:
                return 'arm-cortex-m0'
            return 'arm'
        elif 'avr' in compiler_name.lower():
            return 'avr'
        elif 'riscv' in compiler_name.lower():
            return 'riscv'
        elif 'xtensa' in compiler_name.lower():
            return 'xtensa'
        
        # Check macros
        if '__x86_64__' in macros:
            return 'x86_64'
        elif '__i386__' in macros:
            return 'i386'
        
        return None
    
    def get_confidence(self) -> DetectionConfidence:
        result = self.detect()
        return result.confidence if result else DetectionConfidence.UNKNOWN


class DependencyDetector(BaseDetector):
    """Detect dependencies from various sources"""
    
    def detect(self) -> List[Component]:
        """Detect all dependencies"""
        components = []
        
        # Check package managers
        components.extend(self._detect_conan_deps())
        components.extend(self._detect_vcpkg_deps())
        components.extend(self._detect_git_submodules())
        components.extend(self._detect_platformio_deps())
        
        return components
    
    def _detect_conan_deps(self) -> List[Component]:
        """Detect Conan dependencies"""
        components = []
        
        # Check for conanfile.txt or conanfile.py
        conan_lock = self.project_root / 'conan.lock'
        if conan_lock.exists():
            content = self.read_file(conan_lock)
            if content:
                try:
                    data = json.loads(content)
                    for pkg_id, pkg_data in data.get('graph_lock', {}).get('nodes', {}).items():
                        ref = pkg_data.get('ref', '')
                        if '/' in ref:
                            name, version = ref.split('/', 1)
                            version = version.split('@')[0]  # Remove channel
                            
                            components.append(Component(
                                name=name,
                                version=version,
                                component_type=ComponentType.LIBRARY,
                                purl=f"pkg:conan/{name}@{version}",
                                source="conan.lock",
                                confidence=DetectionConfidence.HIGH
                            ))
                except Exception as e:
                    print(f"Error parsing conan.lock: {e}")
        
        return components
    
    def _detect_vcpkg_deps(self) -> List[Component]:
        """Detect vcpkg dependencies"""
        components = []
        
        vcpkg_json = self.project_root / 'vcpkg.json'
        if vcpkg_json.exists():
            content = self.read_file(vcpkg_json)
            if content:
                try:
                    data = json.loads(content)
                    for dep in data.get('dependencies', []):
                        if isinstance(dep, str):
                            name = dep
                            version = 'unknown'
                        elif isinstance(dep, dict):
                            name = dep.get('name', '')
                            version = dep.get('version', 'unknown')
                        else:
                            continue
                        
                        components.append(Component(
                            name=name,
                            version=version,
                            component_type=ComponentType.LIBRARY,
                            purl=f"pkg:vcpkg/{name}@{version}",
                            source="vcpkg.json",
                            confidence=DetectionConfidence.HIGH
                        ))
                except Exception as e:
                    print(f"Error parsing vcpkg.json: {e}")
        
        return components
    
    def _detect_git_submodules(self) -> List[Component]:
        """Detect Git submodules as dependencies"""
        components = []
        
        gitmodules = self.project_root / '.gitmodules'
        if not gitmodules.exists():
            return components
        
        content = self.read_file(gitmodules)
        if not content:
            return components
        
        current_module = {}
        for line in content.split('\n'):
            line = line.strip()
            if line.startswith('[submodule'):
                if current_module:
                    components.append(self._create_submodule_component(current_module))
                current_module = {}
            elif '=' in line:
                key, value = line.split('=', 1)
                current_module[key.strip()] = value.strip()
        
        if current_module:
            components.append(self._create_submodule_component(current_module))
        
        return components
    
    def _create_submodule_component(self, module_data: Dict[str, str]) -> Component:
        """Create component from submodule data"""
        path = module_data.get('path', '')
        url = module_data.get('url', '')
        
        # Extract name from URL or path
        name = Path(url).stem if url else Path(path).name
        
        # Get commit hash if possible
        version = 'unknown'
        submodule_path = self.project_root / path
        if submodule_path.exists():
            try:
                result = subprocess.run(
                    ['git', 'rev-parse', 'HEAD'],
                    cwd=submodule_path,
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if result.returncode == 0:
                    version = result.stdout.strip()[:8]  # Short hash
            except Exception:
                pass
        
        # Generate PURL
        purl = None
        if 'github.com' in url:
            parts = url.rstrip('.git').split('/')
            if len(parts) >= 2:
                namespace = parts[-2]
                repo = parts[-1]
                purl = f"pkg:github/{namespace}/{repo}@{version}"
        
        return Component(
            name=name,
            version=version,
            component_type=ComponentType.LIBRARY,
            purl=purl,
            source=f"git-submodule:{path}",
            confidence=DetectionConfidence.HIGH,
            properties={'url': url, 'path': path}
        )
    
    def _detect_platformio_deps(self) -> List[Component]:
        """Detect PlatformIO dependencies"""
        components = []
        
        pio_ini = self.project_root / 'platformio.ini'
        if not pio_ini.exists():
            return components
        
        content = self.read_file(pio_ini)
        if not content:
            return components
        
        # Parse lib_deps section
        in_lib_deps = False
        for line in content.split('\n'):
            line = line.strip()
            if line.startswith('lib_deps'):
                in_lib_deps = True
                continue
            elif line.startswith('[') or (line and not line.startswith(' ') and in_lib_deps):
                in_lib_deps = False
            elif in_lib_deps and line:
                # Parse dependency
                parts = line.split('@')
                name = parts[0].strip()
                version = parts[1].strip() if len(parts) > 1 else 'latest'
                
                components.append(Component(
                    name=name,
                    version=version,
                    component_type=ComponentType.LIBRARY,
                    purl=f"pkg:platformio/{name}@{version}",
                    source="platformio.ini",
                    confidence=DetectionConfidence.HIGH
                ))
        
        return components
    
    def get_confidence(self) -> DetectionConfidence:
        components = self.detect()
        return DetectionConfidence.HIGH if components else DetectionConfidence.LOW


class DetectionPipeline:
    """Main pipeline for detecting all components"""
    
    def __init__(self, project_root: Path):
        self.project_root = Path(project_root).resolve()
        self.result = DetectionResult()
    
    def run(self) -> DetectionResult:
        """Run complete detection pipeline"""
        
        print(f"Analyzing project: {self.project_root}")
        
        # Step 1: Detect build system
        print("→ Detecting build system...")
        build_detector = BuildSystemDetector(self.project_root)
        self.result.build_system = build_detector.detect()
        if self.result.build_system:
            print(f"  Found: {self.result.build_system.name} (confidence: {self.result.build_system.confidence.value})")
        else:
            print("  No build system detected")
        
        # Step 2: Detect compiler
        print("→ Detecting compiler...")
        compiler_detector = CompilerDetector(self.project_root)
        self.result.compiler = compiler_detector.detect()
        if self.result.compiler:
            print(f"  Found: {self.result.compiler.name} {self.result.compiler.version}")
            if self.result.compiler.target_arch:
                print(f"  Target: {self.result.compiler.target_arch}")
        else:
            print("  No compiler detected")
        
        # Step 3: Detect dependencies
        print("→ Detecting dependencies...")
        dep_detector = DependencyDetector(self.project_root)
        self.result.components = dep_detector.detect()
        print(f"  Found {len(self.result.components)} dependencies")
        
        # Step 4: Add compiler as a component
        if self.result.compiler:
            compiler_component = Component(
                name=self.result.compiler.name,
                version=self.result.compiler.version,
                component_type=ComponentType.COMPILER,
                purl=f"pkg:generic/{self.result.compiler.name}@{self.result.compiler.version}",
                confidence=DetectionConfidence.HIGH,
                source="compiler-detection",
                properties={
                    'path': str(self.result.compiler.path),
                    'target_arch': self.result.compiler.target_arch
                }
            )
            self.result.components.insert(0, compiler_component)
        
        # Step 5: Create root component
        self.result.root_component = Component(
            name=self.project_root.name,
            version="1.0.0",  # Default, should be overridden
            component_type=ComponentType.APPLICATION,
            confidence=DetectionConfidence.HIGH,
            source="root-project",
            dependencies=[c.name for c in self.result.components]
        )
        
        # Store metadata
        self.result.metadata = {
            'project_root': str(self.project_root),
            'build_system': self.result.build_system.name if self.result.build_system else None,
            'compiler': self.result.compiler.name if self.result.compiler else None,
            'total_components': len(self.result.components)
        }
        
        return self.result
