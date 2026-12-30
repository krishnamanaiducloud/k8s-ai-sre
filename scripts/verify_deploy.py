import io
import json
import urllib.request
import zipfile

# Verify provider catalog includes common enterprise CI options
providers_resp = urllib.request.urlopen('http://localhost:8800/api/pipeline_factory/providers')
provider_catalog = json.loads(providers_resp.read())
provider_ids = {
    provider.get('id')
    for providers in provider_catalog.values()
    for provider in providers
}
required_provider_ids = {'github', 'gitlab', 'jenkins', 'travis', 'circleci', 'teamcity', 'buildkite'}
missing_provider_ids = sorted(required_provider_ids - provider_ids)
if missing_provider_ids:
    raise SystemExit(f'Missing pipeline providers: {missing_provider_ids}')
print('Provider catalog: OK')
print('  providers:', ', '.join(sorted(provider_ids)))

# Test generate endpoint
req = urllib.request.Request(
    'http://localhost:8800/api/pipeline_factory/generate',
    data=json.dumps({
        'pipeline_provider': 'github',
        'source_provider': 'github',
        'repository': 'https://github.com/org/repo',
        'branch': 'main',
        'application_type': 'java',
        'use_thin_entrypoint': True,
        'generate_shared_library': True,
        'custom_prompt': 'Use SonarQube, Wiz, SBOM, Helm deploy, and production approval gates.'
    }).encode(),
    headers={'Content-Type': 'application/json'},
    method='POST'
)
resp = urllib.request.urlopen(req)
data = json.loads(resp.read())
print('Generate endpoint: OK')
print('  files:', len(data.get('files', [])))
print('  validation_checks:', 'checks' in data.get('validation', {}))
print('  thin_capable:', data.get('capabilities', {}).get('supports_thin_entrypoint'))
paths = {f.get('path') for f in data.get('files', [])}
required_paths = {
    'ci/scripts/quality.sh',
    'ci/scripts/security.sh',
    'ci/scripts/terraform.sh',
    'ci/scripts/package.sh',
    'infra/terraform/README.md',
    'infra/terraform/providers/aws/main.tf',
    'infra/terraform/providers/azure/main.tf',
    'infra/terraform/providers/gcp/main.tf',
    'infra/terraform/providers/oci/main.tf',
    'infra/terraform/providers/kubernetes/main.tf',
    'infra/terraform/providers/openshift/main.tf',
    'infra/terraform/providers/hybrid/main.tf',
    'infra/terraform/providers/onprem/main.tf',
    'pipeline-factory/placeholders.env.example',
    'pipeline-factory/prompt.md',
}
missing = sorted(required_paths - paths)
if missing:
    raise SystemExit(f'Missing generated enterprise files: {missing}')
files_by_path = {f.get('path'): f.get('content') for f in data.get('files', [])}
required_terraform_markers = {
    'infra/terraform/providers/aws/main.tf': 'aws_ecr_repository',
    'infra/terraform/providers/azure/main.tf': 'azurerm_container_registry',
    'infra/terraform/providers/gcp/main.tf': 'google_artifact_registry_repository',
    'infra/terraform/providers/oci/main.tf': 'oci_core_vcn',
    'infra/terraform/providers/kubernetes/main.tf': 'kubernetes_network_policy_v1',
    'infra/terraform/providers/openshift/main.tf': 'kubernetes_role_binding_v1',
    'infra/terraform/providers/hybrid/main.tf': 'local_file',
    'infra/terraform/providers/onprem/main.tf': 'local_file',
}
for path, marker in required_terraform_markers.items():
    if marker not in (files_by_path.get(path) or ''):
        raise SystemExit(f'Missing Terraform resource marker {marker} in {path}')
placeholder_keys = {p.get('key') for p in data.get('placeholders', [])}
required_placeholders = {
    'SONAR_HOST_URL',
    'SONAR_TOKEN',
    'WIZ_CLIENT_ID',
    'WIZ_CLIENT_SECRET',
    'WIZ_API_URL',
    'SOURCE_BRANCH',
    'TERRAFORM_WORKING_DIR',
    'AWS_REGION',
    'AZURE_SUBSCRIPTION_ID',
    'GCP_PROJECT_ID',
    'OCI_TENANCY_OCID',
    'KUBERNETES_HOST',
    'OPENSHIFT_API_URL',
    'HYBRID_CONTROL_PLANE_URL',
    'ONPREM_DATACENTER',
}
missing_placeholders = sorted(required_placeholders - placeholder_keys)
if missing_placeholders:
    raise SystemExit(f'Missing enterprise placeholders: {missing_placeholders}')
checks = {c.get('name'): c.get('status') for c in data.get('validation', {}).get('checks', [])}
for name in ('Custom prompt captured', 'SonarQube placeholders', 'Wiz placeholders', 'Terraform cloud placeholders', 'Terraform resource scaffolds'):
    if checks.get(name) != 'passed':
        raise SystemExit(f'Validation check not passed: {name}={checks.get(name)}')

# Test zip endpoint
req2 = urllib.request.Request(
    'http://localhost:8800/api/pipeline_factory/zip',
    data=json.dumps({
        'pipeline_provider': 'github',
        'source_provider': 'github',
        'repository': 'https://github.com/org/repo',
        'branch': 'main',
        'application_type': 'java',
        'use_thin_entrypoint': True,
        'generate_shared_library': True,
        'custom_prompt': 'Use SonarQube, Wiz, SBOM, Helm deploy, and production approval gates.'
    }).encode(),
    headers={'Content-Type': 'application/json'},
    method='POST'
)
resp2 = urllib.request.urlopen(req2)
z = zipfile.ZipFile(io.BytesIO(resp2.read()))
print('ZIP endpoint: OK')
print('  status:', resp2.status)
print('  entries:', len(z.namelist()))
print('  first_files:', z.namelist()[:5])
for entry in sorted(required_paths | {'pipeline-setup.md', 'validation-report.json'}):
    if entry not in z.namelist():
        raise SystemExit(f'Missing ZIP entry: {entry}')

# Test Terraform Factory provider catalog
tf_providers_resp = urllib.request.urlopen('http://localhost:8800/api/terraform_factory/providers')
tf_catalog = json.loads(tf_providers_resp.read())
tf_provider_ids = {provider.get('id') for provider in tf_catalog.get('providers', [])}
required_tf_provider_ids = {'all', 'aws', 'azure', 'gcp', 'oci', 'kubernetes', 'openshift', 'hybrid', 'onprem'}
missing_tf_provider_ids = sorted(required_tf_provider_ids - tf_provider_ids)
if missing_tf_provider_ids:
    raise SystemExit(f'Missing Terraform providers: {missing_tf_provider_ids}')
print('Terraform provider catalog: OK')

# Test Terraform Factory generate endpoint
tf_payload = {
    'cloud_provider': 'all',
    'repository': 'https://github.com/org/infra-app',
    'branch': 'main',
    'app_name': 'sample-application',
    'environment': 'dev',
    'resource_name_prefix': 'sample-application',
    'create_sample_resources': False,
    'custom_prompt': 'Use encrypted remote state, mandatory tags, Checkov, Wiz IaC scan, and manual approval before apply.'
}
tf_req = urllib.request.Request(
    'http://localhost:8800/api/terraform_factory/generate',
    data=json.dumps(tf_payload).encode(),
    headers={'Content-Type': 'application/json'},
    method='POST'
)
tf_resp = urllib.request.urlopen(tf_req)
tf_data = json.loads(tf_resp.read())
print('Terraform Factory generate endpoint: OK')
print('  files:', len(tf_data.get('files', [])))
tf_paths = {f.get('path') for f in tf_data.get('files', [])}
required_tf_paths = {
    'ci/scripts/terraform.sh',
    'terraform-factory/README.md',
    'terraform-factory/prompt.md',
    'terraform-factory/variables.env.example',
    'terraform-factory/quality-gates.yml',
    'infra/terraform/README.md',
    'infra/terraform/backend.tf.example',
    'infra/terraform/env/dev.tfvars.example',
    'infra/terraform/providers/aws/main.tf',
    'infra/terraform/providers/azure/main.tf',
    'infra/terraform/providers/gcp/main.tf',
    'infra/terraform/providers/oci/main.tf',
    'infra/terraform/providers/kubernetes/main.tf',
    'infra/terraform/providers/openshift/main.tf',
    'infra/terraform/providers/hybrid/main.tf',
    'infra/terraform/providers/onprem/main.tf',
}
missing_tf_paths = sorted(required_tf_paths - tf_paths)
if missing_tf_paths:
    raise SystemExit(f'Missing Terraform Factory files: {missing_tf_paths}')
tf_files_by_path = {f.get('path'): f.get('content') for f in tf_data.get('files', [])}
required_tf_markers = {
    'infra/terraform/providers/aws/main.tf': 'aws_ecr_repository',
    'infra/terraform/providers/azure/main.tf': 'azurerm_container_registry',
    'infra/terraform/providers/gcp/main.tf': 'google_artifact_registry_repository',
    'infra/terraform/providers/oci/main.tf': 'oci_core_vcn',
    'infra/terraform/providers/kubernetes/main.tf': 'kubernetes_network_policy_v1',
    'infra/terraform/providers/openshift/main.tf': 'kubernetes_role_binding_v1',
    'infra/terraform/providers/hybrid/main.tf': 'local_file',
    'infra/terraform/providers/onprem/main.tf': 'local_file',
}
for path, marker in required_tf_markers.items():
    if marker not in (tf_files_by_path.get(path) or ''):
        raise SystemExit(f'Missing Terraform Factory marker {marker} in {path}')
tf_placeholder_keys = {p.get('key') for p in tf_data.get('placeholders', [])}
required_tf_placeholders = {
    'TERRAFORM_WORKING_DIR',
    'TERRAFORM_BACKEND_CONFIG',
    'AWS_REGION',
    'AZURE_SUBSCRIPTION_ID',
    'GCP_PROJECT_ID',
    'OCI_TENANCY_OCID',
    'KUBERNETES_HOST',
    'OPENSHIFT_API_URL',
    'HYBRID_CONTROL_PLANE_URL',
    'ONPREM_DATACENTER',
}
missing_tf_placeholders = sorted(required_tf_placeholders - tf_placeholder_keys)
if missing_tf_placeholders:
    raise SystemExit(f'Missing Terraform Factory placeholders: {missing_tf_placeholders}')
tf_checks = {c.get('name'): c.get('status') for c in tf_data.get('validation', {}).get('checks', [])}
for name in ('Terraform runner generated', 'Terraform cloud placeholders', 'Terraform resource scaffolds', 'Industrial guardrails', 'Custom prompt captured'):
    if tf_checks.get(name) != 'passed':
        raise SystemExit(f'Terraform Factory validation check not passed: {name}={tf_checks.get(name)}')

# Test Terraform Factory zip endpoint
tf_zip_req = urllib.request.Request(
    'http://localhost:8800/api/terraform_factory/zip',
    data=json.dumps(tf_payload).encode(),
    headers={'Content-Type': 'application/json'},
    method='POST'
)
tf_zip_resp = urllib.request.urlopen(tf_zip_req)
tf_zip = zipfile.ZipFile(io.BytesIO(tf_zip_resp.read()))
print('Terraform Factory ZIP endpoint: OK')
print('  entries:', len(tf_zip.namelist()))
for entry in sorted(required_tf_paths | {'terraform-factory-specification.json', 'validation-report.json', 'placeholders.json'}):
    if entry not in tf_zip.namelist():
        raise SystemExit(f'Missing Terraform Factory ZIP entry: {entry}')

# Test advanced compound Terraform Factory endpoint
compound_payload = {
    'cloud_provider': 'all',
    'repository': 'https://github.com/org/compound-app',
    'branch': 'main',
    'app_name': 'commerce-platform',
    'environment': 'stage',
    'resource_name_prefix': 'commerce-stage',
    'application_complexity': 'compound',
    'architecture_pattern': 'event-driven',
    'component_blueprint': 'web|frontend|nodejs|public|2|api\napi|service|java|internal|3|worker\nworker|worker|python|private|2|',
    'shared_services': ['identity', 'secrets', 'observability', 'policy', 'event-stream'],
    'environment_strategy': 'account-per-environment',
    'traffic_strategy': 'global-failover',
    'resiliency_tier': 'mission-critical',
    'service_mesh_mode': 'required',
    'custom_prompt': 'Generate compound Terraform with component contracts, dependency graph, shared services, and promotion gates.'
}
compound_req = urllib.request.Request(
    'http://localhost:8800/api/terraform_factory/generate',
    data=json.dumps(compound_payload).encode(),
    headers={'Content-Type': 'application/json'},
    method='POST'
)
compound_resp = urllib.request.urlopen(compound_req)
compound_data = json.loads(compound_resp.read())
if not compound_data.get('advanced_enabled'):
    raise SystemExit('Advanced compound Terraform mode was not enabled')
compound_paths = {f.get('path') for f in compound_data.get('files', [])}
required_compound_paths = {
    'infra/terraform/applications/compound/README.md',
    'infra/terraform/applications/compound/main.tf',
    'infra/terraform/applications/compound/variables.tf',
    'infra/terraform/applications/compound/outputs.tf',
    'infra/terraform/applications/compound/env/compound.tfvars.example',
    'infra/terraform/modules/workload-component/main.tf',
    'infra/terraform/modules/shared-platform-services/main.tf',
    'terraform-factory/compound-application.yml',
    'terraform-factory/advanced-topology.md',
    'terraform-factory/promotion-plan.yml',
}
missing_compound_paths = sorted(required_compound_paths - compound_paths)
if missing_compound_paths:
    raise SystemExit(f'Missing advanced Terraform Factory files: {missing_compound_paths}')
compound_files_by_path = {f.get('path'): f.get('content') for f in compound_data.get('files', [])}
compound_markers = {
    'infra/terraform/applications/compound/main.tf': ['compound_application_topology', 'component_dependencies', 'module "component_contracts"', 'module "shared_platform_services"'],
    'infra/terraform/modules/workload-component/main.tf': ['workload_component_contract'],
    'terraform-factory/compound-application.yml': ['terraform_factory:', 'application_components:', 'shared_platform_services:', '- name: "web"'],
    'terraform-factory/promotion-plan.yml': ['terraform_factory_promotion', 'dependency_graph_review', 'component_slo_review'],
}
for path, markers in compound_markers.items():
    content = compound_files_by_path.get(path) or ''
    for marker in markers:
        if marker not in content:
            raise SystemExit(f'Missing advanced Terraform marker {marker} in {path}')
compound_placeholder_keys = {p.get('key') for p in compound_data.get('placeholders', [])}
required_compound_placeholders = {
    'APPLICATION_COMPLEXITY',
    'COMPOUND_ARCHITECTURE_PATTERN',
    'APPLICATION_COMPONENTS_JSON',
    'SHARED_PLATFORM_SERVICES',
    'ENVIRONMENT_STRATEGY',
    'TRAFFIC_STRATEGY',
    'RESILIENCY_TIER',
    'SERVICE_MESH_MODE',
    'GLOBAL_TRAFFIC_POLICY',
    'COMPONENT_SLO_CONFIG',
}
missing_compound_placeholders = sorted(required_compound_placeholders - compound_placeholder_keys)
if missing_compound_placeholders:
    raise SystemExit(f'Missing advanced Terraform placeholders: {missing_compound_placeholders}')
compound_checks = {c.get('name'): c.get('status') for c in compound_data.get('validation', {}).get('checks', [])}
if compound_checks.get('Advanced compound topology') != 'passed':
    raise SystemExit(f"Advanced compound topology check not passed: {compound_checks.get('Advanced compound topology')}")
print('Advanced Terraform Factory generate endpoint: OK')
print('  files:', len(compound_data.get('files', [])))

compound_zip_req = urllib.request.Request(
    'http://localhost:8800/api/terraform_factory/zip',
    data=json.dumps(compound_payload).encode(),
    headers={'Content-Type': 'application/json'},
    method='POST'
)
compound_zip_resp = urllib.request.urlopen(compound_zip_req)
compound_zip = zipfile.ZipFile(io.BytesIO(compound_zip_resp.read()))
for entry in sorted(required_compound_paths | {'terraform-factory-specification.json', 'validation-report.json', 'placeholders.json'}):
    if entry not in compound_zip.namelist():
        raise SystemExit(f'Missing advanced Terraform Factory ZIP entry: {entry}')
print('Advanced Terraform Factory ZIP endpoint: OK')
print('  entries:', len(compound_zip.namelist()))

# Verify health
req3 = urllib.request.Request('http://localhost:8800/api/cluster/health')
resp3 = urllib.request.urlopen(req3)
health = json.loads(resp3.read())
print('Health:', health.get('status'))
