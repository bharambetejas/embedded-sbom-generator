#!/usr/bin/env python3
"""
Embedded C++ SBOM Generator - CLI Tool

Generate NTIA-compliant SBOMs for embedded C++ projects.
"""

import argparse
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from sbom_core import DetectionPipeline, DetectionResult, Component
from sbom_generators import SPDXGenerator, CycloneDXGenerator, NTIAValidator


def merge_detection_results(static_result: DetectionResult, 
                            build_result: DetectionResult = None,
                            compdb_components: list = None) -> DetectionResult:
    """
    Merge results from multiple detection methods
    
    Priority: build-time > compilation DB > static
    Components found in multiple sources get confidence boost
    """
    
    merged = DetectionResult()
    component_map = {}  # name -> Component
    
    # Start with static result as base
    if static_result:
        merged.build_system = static_result.build_system
        merged.compiler = static_result.compiler
        merged.root_component = static_result.root_component
        merged.metadata = static_result.metadata.copy()
        
        for comp in static_result.components:
            component_map[comp.name] = comp
    
    # Merge build-time results (higher priority)
    if build_result:
        # Override compiler if build-time has better info
        if build_result.compiler and not static_result.compiler:
            merged.compiler = build_result.compiler
        
        # Merge components
        for comp in build_result.components:
            if comp.name in component_map:
                # Component found in both - boost confidence
                existing = component_map[comp.name]
                existing.confidence = min(existing.confidence.value + 0.2, 1.0)
                
                # Use build-time version if it's not unknown
                if comp.version != 'unknown':
                    existing.version = comp.version
                
                # Merge properties
                existing.properties.update(comp.properties)
                existing.source = f"{existing.source}+build-time"
            else:
                # New component from build-time
                component_map[comp.name] = comp
    
    # Merge compilation database components
    if compdb_components:
        for comp in compdb_components:
            if comp.name in component_map:
                # Found in multiple sources - boost confidence
                existing = component_map[comp.name]
                existing.confidence = min(existing.confidence.value + 0.1, 1.0)
                
                if comp.version != 'unknown':
                    existing.version = comp.version
                
                existing.properties.update(comp.properties)
                existing.source = f"{existing.source}+compdb"
            else:
                # New component from compilation DB
                component_map[comp.name] = comp
    
    # Build final component list
    merged.components = list(component_map.values())
    
    # Update metadata
    merged.metadata['detection_mode'] = 'hybrid'
    merged.metadata['total_components'] = len(merged.components)
    merged.metadata['sources'] = []
    if static_result:
        merged.metadata['sources'].append('static')
    if build_result:
        merged.metadata['sources'].append('build-time')
    if compdb_components:
        merged.metadata['sources'].append('compilation-database')
    
    return merged


from sbom_core import DetectionPipeline, DetectionResult
from sbom_generators import SPDXGenerator, CycloneDXGenerator, NTIAValidator


def main():
    parser = argparse.ArgumentParser(
        description='Generate NTIA-compliant SBOM for embedded C++ projects',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate CycloneDX SBOM
  %(prog)s /path/to/project -o sbom.json
  
  # Generate SPDX SBOM
  %(prog)s /path/to/project -o sbom.spdx.json --format spdx
  
  # Generate both formats
  %(prog)s /path/to/project -o sbom --format both
  
  # Validate existing SBOM
  %(prog)s --validate sbom.json --format cyclonedx
        """
    )
    
    parser.add_argument(
        'project_path',
        nargs='?',
        type=Path,
        help='Path to the project root directory'
    )
    
    parser.add_argument(
        '-o', '--output',
        type=str,
        default='sbom',
        help='Output file path (default: sbom)'
    )
    
    parser.add_argument(
        '-f', '--format',
        choices=['spdx', 'cyclonedx', 'both'],
        default='cyclonedx',
        help='SBOM format (default: cyclonedx)'
    )
    
    parser.add_argument(
        '-m', '--mode',
        choices=['static', 'build-time', 'hybrid'],
        default='static',
        help='Analysis mode: static (pre-build), build-time (during build), hybrid (both)'
    )
    
    parser.add_argument(
        '--build-log',
        type=Path,
        help='Build log file from compiler wrapper (for build-time mode)'
    )
    
    parser.add_argument(
        '--compile-commands',
        type=Path,
        help='Path to compile_commands.json for deep analysis'
    )
    
    parser.add_argument(
        '--validate',
        type=Path,
        help='Validate an existing SBOM file against NTIA requirements'
    )
    
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose output'
    )
    
    parser.add_argument(
        '--version',
        action='version',
        version='%(prog)s 1.0.0'
    )
    
    args = parser.parse_args()
    
    # Validation mode
    if args.validate:
        return validate_sbom(args.validate, args.format, args.verbose)
    
    # Generation mode
    if not args.project_path:
        parser.error("project_path is required when not using --validate")
    
    if not args.project_path.exists():
        print(f"Error: Project path does not exist: {args.project_path}")
        return 1
    
    return generate_sbom(args.project_path, args.output, args.format, args.verbose,
                        mode=args.mode, build_log=args.build_log, 
                        compile_commands=args.compile_commands)


def generate_sbom(project_path: Path, output: str, format_type: str, verbose: bool, mode: str = 'static',
                  build_log: Path = None, compile_commands: Path = None) -> int:
    """Generate SBOM for project"""
    
    print("=" * 70)
    print(f"Embedded C++ SBOM Generator v1.0.0 ({mode} mode)")
    print("=" * 70)
    print()
    
    # Initialize result
    result = None
    
    if mode == 'static':
        # Original static analysis mode
        pipeline = DetectionPipeline(project_path)
        result = pipeline.run()
    
    elif mode == 'build-time':
        # Build-time analysis from logs
        if not build_log:
            # Try to find build log in common locations
            build_log = project_path / 'build' / 'sbom-build.jsonl'
            if not build_log.exists():
                build_log = project_path / 'sbom-build.jsonl'
        
        if not build_log or not build_log.exists():
            print("Error: Build log not found. Use --build-log to specify location.")
            print("Run your build with the compiler wrapper to generate the log.")
            return 1
        
        from sbom_build_analyzer import BuildTimeAnalyzer
        analyzer = BuildTimeAnalyzer(build_log)
        result = analyzer.analyze()
    
    elif mode == 'hybrid':
        # Combine static and build-time analysis
        print("Running hybrid analysis (static + build-time)...")
        print()
        
        # Phase 1: Static analysis
        print("→ Phase 1: Static Analysis")
        pipeline = DetectionPipeline(project_path)
        static_result = pipeline.run()
        print()
        
        # Phase 2: Build-time analysis (if available)
        build_result = None
        if build_log and build_log.exists():
            print("→ Phase 2: Build-Time Analysis")
            from sbom_build_analyzer import BuildTimeAnalyzer
            analyzer = BuildTimeAnalyzer(build_log)
            build_result = analyzer.analyze()
            print()
        
        # Phase 3: Compilation database analysis (if available)
        compdb_result = None
        if not compile_commands:
            compile_commands = project_path / 'build' / 'compile_commands.json'
            if not compile_commands.exists():
                compile_commands = project_path / 'compile_commands.json'
        
        if compile_commands and compile_commands.exists():
            print("→ Phase 3: Compilation Database Analysis")
            from sbom_compdb_analyzer import CompilationDatabaseAnalyzer
            compdb_analyzer = CompilationDatabaseAnalyzer(compile_commands, project_path)
            compdb_components = compdb_analyzer.analyze()
            print()
        else:
            compdb_components = []
        
        # Merge results
        print("→ Merging Results...")
        result = merge_detection_results(static_result, build_result, compdb_components)
        print()
    
    if not result:
        print("Error: No detection results generated")
        return 1
    
    print()
    print("=" * 70)
    print("Detection Summary")
    print("=" * 70)
    print(f"Build System: {result.build_system.name if result.build_system else 'Not detected'}")
    print(f"Compiler: {result.compiler.name if result.compiler else 'Not detected'} "
          f"{result.compiler.version if result.compiler else ''}")
    print(f"Components Detected: {len(result.components)}")
    print()
    
    if verbose and result.components:
        print("Components:")
        for comp in result.components:
            print(f"  - {comp.name} @ {comp.version} ({comp.component_type.value})")
            print(f"    Source: {comp.source}")
            print(f"    Confidence: {comp.confidence.value}")
        print()
    
    # Generate SBOM(s)
    print("=" * 70)
    print("Generating SBOM")
    print("=" * 70)
    
    success = True
    
    if format_type in ['cyclonedx', 'both']:
        output_path = Path(f"{output}.cdx.json" if format_type == 'both' else f"{output}")
        if not str(output_path).endswith('.json'):
            output_path = Path(f"{output_path}.json")
        
        print(f"→ Generating CycloneDX 1.5 SBOM...")
        cdx_gen = CycloneDXGenerator(result)
        cdx_gen.save(output_path)
        
        # Validate
        validator = NTIAValidator(cdx_gen.generate(), 'cyclonedx')
        if validator.validate():
            print("  ✅ CycloneDX SBOM is NTIA compliant")
        else:
            print("  ⚠️  CycloneDX SBOM has validation issues")
            if verbose:
                print(validator.get_report())
            success = False
        print()
    
    if format_type in ['spdx', 'both']:
        output_path = Path(f"{output}.spdx.json" if format_type == 'both' else f"{output}")
        if not str(output_path).endswith('.json'):
            output_path = Path(f"{output_path}.json")
        
        print(f"→ Generating SPDX 2.3 SBOM...")
        spdx_gen = SPDXGenerator(result)
        spdx_gen.save(output_path)
        
        # Validate
        validator = NTIAValidator(spdx_gen.generate(), 'spdx')
        if validator.validate():
            print("  ✅ SPDX SBOM is NTIA compliant")
        else:
            print("  ⚠️  SPDX SBOM has validation issues")
            if verbose:
                print(validator.get_report())
            success = False
        print()
    
    print("=" * 70)
    print("Generation Complete!")
    print("=" * 70)
    
    return 0 if success else 1


def validate_sbom(sbom_path: Path, format_type: str, verbose: bool) -> int:
    """Validate existing SBOM file"""
    
    if not sbom_path.exists():
        print(f"Error: SBOM file does not exist: {sbom_path}")
        return 1
    
    print(f"Validating SBOM: {sbom_path}")
    print(f"Format: {format_type}")
    print()
    
    try:
        import json
        with open(sbom_path) as f:
            sbom_data = json.load(f)
        
        validator = NTIAValidator(sbom_data, format_type)
        is_valid = validator.validate()
        
        print(validator.get_report())
        
        return 0 if is_valid else 1
    
    except Exception as e:
        print(f"Error validating SBOM: {e}")
        return 1


if __name__ == '__main__':
    sys.exit(main())
