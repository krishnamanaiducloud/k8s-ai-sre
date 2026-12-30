KIND_CLUSTER ?= aiops-demo
NAMESPACE ?= ai
RELEASE ?= sre
IMAGE ?= k8s-ai-agent:3.1.10
BASE_URL ?= http://localhost:8800
SCANNER_BUILD_ARGS ?= --build-arg INSTALL_TRIVY=1

.PHONY: kind-create kind-build-load kind-install kind-observability kind-smoke kind-reset kind-clean pilot-validate

kind-create:
	kind create cluster --name $(KIND_CLUSTER) --config kind-cluster.yaml

kind-build-load:
	IMAGE=$(IMAGE) sh ./app/build-image.sh $(SCANNER_BUILD_ARGS)
	kind load docker-image $(IMAGE) --name $(KIND_CLUSTER)

kind-install:
	helm upgrade --install $(RELEASE) ./chart/k8s-ai-sre -n $(NAMESPACE) --create-namespace -f chart/k8s-ai-sre/values-kind.yaml
	kubectl -n $(NAMESPACE) rollout status deploy/$(RELEASE)-k8s-ai-sre --timeout=180s

kind-observability:
	bash scripts/install_observability_kind.sh

kind-smoke:
	python scripts/route_smoke.py --base-url $(BASE_URL)
	python scripts/demo_rca_smoke.py --base-url $(BASE_URL) --live

kind-reset:
	helm uninstall $(RELEASE) -n $(NAMESPACE) || true
	kubectl delete namespace $(NAMESPACE) --ignore-not-found=true

kind-clean:
	kind delete cluster --name $(KIND_CLUSTER)

pilot-validate:
	python scripts/validate_pilot.py --static-only
