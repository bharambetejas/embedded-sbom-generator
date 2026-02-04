"""
SBOM Output Generators - SPDX 2.3 and CycloneDX 1.5

Generates NTIA-compliant SBOMs in standard formats.
"""

import json
import uuid
from datetime import datetime
from typing import Dict, List, Any
from pathlib import Path

from sbom_core import DetectionResult, Component, ComponentType


class SPDXGenerator:
    """Generate SPDX 2.3 format SBOM"""
    
    SPDX_VERSION = "SPDX-2.3"
    DATA_LICENSE = "CC0-1.0"
    
    def __init__(self, detection_result: DetectionResult):
        self.result = detection_result
        self.doc_namespace = f"https://sbom.embedded.healthcare/{uuid.uuid4()}"
    
    def generate(self) -> Dict[str, Any]:
        """Generate complete SPDX document"""
        
        doc = {
            "spdxVersion": self.SPDX_VERSION,
            "dataLicense": self.DATA_LICENSE,
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{self.result.root_component.name}-SBOM",
            "documentNamespace": self.doc_namespace,
            "creationInfo": self._create_creation_info(),
            "packages": self._create_packages(),
            "relationships": self._create_relationships()
        }
        
        return doc
    
    def _create_creation_info(self) -> Dict[str, Any]:
        """Create SPDX creation info section"""
        return {
            "created": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": [
                "Tool: embedded-sbom-generator-1.0.0",
                "Organization: Healthcare Device Security"
            ],
            "licenseListVersion": "3.21"
        }
    
    def _create_packages(self) -> List[Dict[str, Any]]:
        """Create SPDX packages from components"""
        packages = []
        
        # Add root package
        if self.result.root_component:
            packages.append(self._component_to_spdx_package(
                self.result.root_component,
                is_root=True
            ))
        
        # Add all detected components
        for idx, component in enumerate(self.result.components):
            packages.append(self._component_to_spdx_package(component, idx))
        
        return packages
    
    def _component_to_spdx_package(self, component: Component, idx: int = 0, is_root: bool = False) -> Dict[str, Any]:
        """Convert Component to SPDX Package"""
        
        spdx_id = "SPDXRef-Package-Root" if is_root else f"SPDXRef-Package-{idx}"
        
        package = {
            "SPDXID": spdx_id,
            "name": component.name,
            "versionInfo": component.version,
            "downloadLocation": component.purl or "NOASSERTION",
            "filesAnalyzed": False,
            "supplier": f"Organization: {component.supplier}" if component.supplier else "NOASSERTION",
        }
        
        # Add license if available
        if component.license:
            package["licenseConcluded"] = component.license
            package["licenseDeclared"] = component.license
        else:
            package["licenseConcluded"] = "NOASSERTION"
            package["licenseDeclared"] = "NOASSERTION"
        
        # Add checksums if available
        if component.hash_sha256:
            package["checksums"] = [{
                "algorithm": "SHA256",
                "checksumValue": component.hash_sha256
            }]
        
        # Add external refs (PURL)
        if component.purl:
            package["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": component.purl
            }]
        
        # Add custom properties as annotations
        if component.properties:
            package["annotations"] = []
            for key, value in component.properties.items():
                package["annotations"].append({
                    "annotationDate": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "annotationType": "OTHER",
                    "annotator": "Tool: embedded-sbom-generator",
                    "comment": f"{key}: {value}"
                })
        
        return package
    
    def _create_relationships(self) -> List[Dict[str, Any]]:
        """Create SPDX relationships"""
        relationships = [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-Package-Root"
            }
        ]
        
        # Add dependency relationships
        if self.result.root_component:
            for idx, component in enumerate(self.result.components):
                relationships.append({
                    "spdxElementId": "SPDXRef-Package-Root",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": f"SPDXRef-Package-{idx}"
                })
        
        return relationships
    
    def save(self, output_path: Path) -> None:
        """Save SPDX document to file"""
        doc = self.generate()
        with open(output_path, 'w') as f:
            json.dump(doc, f, indent=2)
        print(f"SPDX SBOM saved to: {output_path}")


class CycloneDXGenerator:
    """Generate CycloneDX 1.5 format SBOM"""
    
    SPEC_VERSION = "1.5"
    
    def __init__(self, detection_result: DetectionResult):
        self.result = detection_result
        self.bom_serial_number = f"urn:uuid:{uuid.uuid4()}"
    
    def generate(self) -> Dict[str, Any]:
        """Generate complete CycloneDX BOM"""
        
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": self.SPEC_VERSION,
            "serialNumber": self.bom_serial_number,
            "version": 1,
            "metadata": self._create_metadata(),
            "components": self._create_components(),
            "dependencies": self._create_dependencies()
        }
        
        return bom
    
    def _create_metadata(self) -> Dict[str, Any]:
        """Create CycloneDX metadata section"""
        metadata = {
            "timestamp": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{
                "vendor": "Healthcare Device Security",
                "name": "embedded-sbom-generator",
                "version": "1.0.0"
            }]
        }
        
        # Add root component as metadata component
        if self.result.root_component:
            metadata["component"] = {
                "type": "application",
                "name": self.result.root_component.name,
                "version": self.result.root_component.version,
                "bom-ref": self._get_bom_ref(self.result.root_component)
            }
        
        # Add build system info
        if self.result.build_system:
            if "properties" not in metadata:
                metadata["properties"] = []
            metadata["properties"].append({
                "name": "build:system",
                "value": self.result.build_system.name
            })
        
        return metadata
    
    def _create_components(self) -> List[Dict[str, Any]]:
        """Create CycloneDX components from detected components"""
        components = []
        
        for component in self.result.components:
            components.append(self._component_to_cyclonedx(component))
        
        return components
    
    def _component_to_cyclonedx(self, component: Component) -> Dict[str, Any]:
        """Convert Component to CycloneDX component"""
        
        cdx_component = {
            "type": self._map_component_type(component.component_type),
            "bom-ref": self._get_bom_ref(component),
            "name": component.name,
            "version": component.version
        }
        
        # Add PURL
        if component.purl:
            cdx_component["purl"] = component.purl
        
        # Add supplier
        if component.supplier:
            cdx_component["supplier"] = {
                "name": component.supplier
            }
        
        # Add licenses
        if component.license:
            cdx_component["licenses"] = [{
                "license": {
                    "id": component.license
                }
            }]
        
        # Add hashes
        if component.hash_sha256:
            cdx_component["hashes"] = [{
                "alg": "SHA-256",
                "content": component.hash_sha256
            }]
        
        # Add properties (including confidence score)
        properties = []
        
        # Detection confidence
        properties.append({
            "name": "sbom:detection:confidence",
            "value": str(component.confidence.value)
        })
        
        # Detection source
        if component.source:
            properties.append({
                "name": "sbom:detection:source",
                "value": component.source
            })
        
        # Custom properties
        for key, value in component.properties.items():
            properties.append({
                "name": f"custom:{key}",
                "value": str(value)
            })
        
        if properties:
            cdx_component["properties"] = properties
        
        return cdx_component
    
    def _create_dependencies(self) -> List[Dict[str, Any]]:
        """Create dependency graph"""
        dependencies = []
        
        # Root component dependencies
        if self.result.root_component:
            root_deps = {
                "ref": self._get_bom_ref(self.result.root_component),
                "dependsOn": [self._get_bom_ref(c) for c in self.result.components]
            }
            dependencies.append(root_deps)
        
        # Individual component dependencies (if available)
        for component in self.result.components:
            if component.dependencies:
                comp_deps = {
                    "ref": self._get_bom_ref(component),
                    "dependsOn": component.dependencies
                }
                dependencies.append(comp_deps)
        
        return dependencies
    
    def _get_bom_ref(self, component: Component) -> str:
        """Generate BOM reference for component"""
        if component.purl:
            return component.purl
        return f"pkg:generic/{component.name}@{component.version}"
    
    def _map_component_type(self, comp_type: ComponentType) -> str:
        """Map ComponentType to CycloneDX type"""
        mapping = {
            ComponentType.APPLICATION: "application",
            ComponentType.LIBRARY: "library",
            ComponentType.FRAMEWORK: "framework",
            ComponentType.COMPILER: "application",
            ComponentType.BUILD_TOOL: "application",
            ComponentType.OPERATING_SYSTEM: "operating-system",
            ComponentType.FIRMWARE: "firmware"
        }
        return mapping.get(comp_type, "library")
    
    def save(self, output_path: Path) -> None:
        """Save CycloneDX BOM to file"""
        bom = self.generate()
        with open(output_path, 'w') as f:
            json.dump(bom, f, indent=2)
        print(f"CycloneDX SBOM saved to: {output_path}")


class NTIAValidator:
    """Validate SBOM against NTIA minimum elements"""
    
    REQUIRED_FIELDS = [
        "supplier_name",
        "component_name",
        "version",
        "dependency_relationship",
        "sbom_author",
        "timestamp"
    ]
    
    def __init__(self, sbom_data: Dict[str, Any], format_type: str = "cyclonedx"):
        self.sbom = sbom_data
        self.format = format_type
        self.errors = []
        self.warnings = []
    
    def validate(self) -> bool:
        """Validate SBOM against NTIA minimum elements"""
        
        if self.format == "cyclonedx":
            return self._validate_cyclonedx()
        elif self.format == "spdx":
            return self._validate_spdx()
        else:
            self.errors.append(f"Unknown format: {self.format}")
            return False
    
    def _validate_cyclonedx(self) -> bool:
        """Validate CycloneDX BOM"""
        
        # Check metadata
        if "metadata" not in self.sbom:
            self.errors.append("Missing metadata section")
            return False
        
        # Check timestamp (NTIA: timestamp)
        if "timestamp" not in self.sbom["metadata"]:
            self.errors.append("Missing timestamp in metadata")
        
        # Check tools/author (NTIA: sbom_author)
        if "tools" not in self.sbom["metadata"]:
            self.warnings.append("Missing tools/author in metadata")
        
        # Check components
        if "components" not in self.sbom or not self.sbom["components"]:
            self.errors.append("Missing or empty components list")
            return False
        
        # Validate each component
        for idx, component in enumerate(self.sbom["components"]):
            self._validate_cyclonedx_component(component, idx)
        
        # Check dependencies (NTIA: dependency_relationship)
        if "dependencies" not in self.sbom or not self.sbom["dependencies"]:
            self.warnings.append("Missing dependency relationships")
        
        return len(self.errors) == 0
    
    def _validate_cyclonedx_component(self, component: Dict[str, Any], idx: int) -> None:
        """Validate individual CycloneDX component"""
        
        # Check component name (NTIA: component_name)
        if "name" not in component:
            self.errors.append(f"Component {idx}: Missing name")
        
        # Check version (NTIA: version)
        if "version" not in component:
            self.errors.append(f"Component {idx}: Missing version")
        
        # Check supplier (NTIA: supplier_name) - warning only
        if "supplier" not in component and "publisher" not in component:
            self.warnings.append(f"Component {idx} ({component.get('name', 'unknown')}): Missing supplier")
        
        # Check unique identifier (NTIA: other_unique_identifiers)
        has_identifier = any([
            "purl" in component,
            "cpe" in component,
            "hashes" in component
        ])
        if not has_identifier:
            self.warnings.append(f"Component {idx} ({component.get('name', 'unknown')}): No unique identifier (PURL, CPE, or hash)")
    
    def _validate_spdx(self) -> bool:
        """Validate SPDX document"""
        
        # Check SPDX version
        if "spdxVersion" not in self.sbom:
            self.errors.append("Missing spdxVersion")
            return False
        
        # Check creation info (NTIA: timestamp, sbom_author)
        if "creationInfo" not in self.sbom:
            self.errors.append("Missing creationInfo")
            return False
        
        creation_info = self.sbom["creationInfo"]
        if "created" not in creation_info:
            self.errors.append("Missing created timestamp")
        if "creators" not in creation_info:
            self.errors.append("Missing creators")
        
        # Check packages
        if "packages" not in self.sbom or not self.sbom["packages"]:
            self.errors.append("Missing or empty packages list")
            return False
        
        # Validate each package
        for idx, package in enumerate(self.sbom["packages"]):
            self._validate_spdx_package(package, idx)
        
        # Check relationships (NTIA: dependency_relationship)
        if "relationships" not in self.sbom or not self.sbom["relationships"]:
            self.warnings.append("Missing relationships")
        
        return len(self.errors) == 0
    
    def _validate_spdx_package(self, package: Dict[str, Any], idx: int) -> None:
        """Validate individual SPDX package"""
        
        # Check package name (NTIA: component_name)
        if "name" not in package:
            self.errors.append(f"Package {idx}: Missing name")
        
        # Check version (NTIA: version)
        if "versionInfo" not in package:
            self.errors.append(f"Package {idx}: Missing versionInfo")
        
        # Check supplier (NTIA: supplier_name) - warning only
        supplier = package.get("supplier", "NOASSERTION")
        if supplier == "NOASSERTION":
            self.warnings.append(f"Package {idx} ({package.get('name', 'unknown')}): No supplier information")
        
        # Check download location (NTIA: other_unique_identifiers)
        download = package.get("downloadLocation", "NOASSERTION")
        if download == "NOASSERTION":
            self.warnings.append(f"Package {idx} ({package.get('name', 'unknown')}): No download location")
    
    def get_report(self) -> str:
        """Get validation report"""
        report = []
        report.append("=== NTIA SBOM Validation Report ===\n")
        
        if not self.errors and not self.warnings:
            report.append("✅ SBOM is NTIA compliant!")
        else:
            if self.errors:
                report.append(f"❌ ERRORS ({len(self.errors)}):")
                for error in self.errors:
                    report.append(f"   - {error}")
                report.append("")
            
            if self.warnings:
                report.append(f"⚠️  WARNINGS ({len(self.warnings)}):")
                for warning in self.warnings:
                    report.append(f"   - {warning}")
                report.append("")
            
            if not self.errors:
                report.append("✅ SBOM meets NTIA minimum requirements (with warnings)")
        
        return "\n".join(report)
