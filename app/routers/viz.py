"""Visualization graph endpoints — /api/viz/* routes.

Covers: heatmap, deploy-frequency, network-flow, treemap, sparklines,
cost-sunburst, sankey, radar, chord, burn-rate, node-pressure,
rbac-sunburst, waterfall, config-drift, cluster-radar, scaling-timeline,
dns-flow, cert-expiry, api-latency, gauges, gantt, sla-calendar,
alert-matrix, image-graph, force-graph, donut, bubble, pv-bar,
flamegraph, waffle, ridgeline, parallel-coords, stream, hexbin,
radial, node-matrix, lollipop, violin, circle-pack, marimekko,
globe, dag.
"""

import asyncio
from fastapi import APIRouter

from executor import executor as _executor

import pod_resource_heatmap
import deployment_frequency_tracker
import network_flow_visualizer
import node_capacity_treemap
import error_rate_sparkline
import namespace_cost_sunburst
import pod_lifecycle_sankey
import cluster_health_radar
import traffic_flow_chord
import incident_burn_rate
import node_pressure_timeline
import rbac_permission_sunburst
import pod_scheduling_waterfall
import config_drift_timeline
import cluster_comparison_radar
import workload_scaling_timeline
import dns_query_flow
import certificate_expiry_timeline
import api_server_latency_histogram
import resource_utilization_gauge
import deployment_timeline_gantt
import sla_breach_calendar
import alert_correlation_matrix
import container_image_graph
import workload_dependency_force_graph
import namespace_resource_donut
import replica_distribution_bubble
import pv_capacity_stacked_bar
import resource_flamegraph
import pod_status_waffle
import latency_ridgeline
import resource_parallel_coordinates
import event_stream_graph
import request_rate_hexbin
import radial_bar_activity
import node_network_matrix
import compliance_lollipop
import pod_age_distribution
import namespace_topology_map
import cost_allocation_marimekko
import ingress_traffic_globe
import change_impact_dag

router = APIRouter(tags=["visualizations"])


# --- Pod resource heatmap ---


@router.post("/api/viz/heatmap/analyze")
async def api_heatmap_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, pod_resource_heatmap.analyze)


@router.get("/api/viz/heatmap/data")
async def api_heatmap_data():
    return pod_resource_heatmap.get_heatmap()


@router.get("/api/viz/heatmap/summary")
async def api_heatmap_summary():
    return pod_resource_heatmap.get_summary()


# --- Deployment frequency tracker (DORA) ---


@router.post("/api/viz/deploy-frequency/analyze")
async def api_deploy_freq_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, deployment_frequency_tracker.analyze)


@router.get("/api/viz/deploy-frequency/timeline")
async def api_deploy_freq_timeline():
    return {"timeline": deployment_frequency_tracker.get_timeline()}


@router.get("/api/viz/deploy-frequency/summary")
async def api_deploy_freq_summary():
    return deployment_frequency_tracker.get_summary()


# --- Network flow visualizer ---


@router.post("/api/viz/network-flow/analyze")
async def api_network_flow_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, network_flow_visualizer.analyze)


@router.get("/api/viz/network-flow/graph")
async def api_network_flow_graph():
    return network_flow_visualizer.get_graph()


@router.get("/api/viz/network-flow/summary")
async def api_network_flow_summary():
    return network_flow_visualizer.get_summary()


# --- Node capacity treemap ---


@router.post("/api/viz/treemap/analyze")
async def api_treemap_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, node_capacity_treemap.analyze)


@router.get("/api/viz/treemap/data")
async def api_treemap_data():
    return node_capacity_treemap.get_treemap()


@router.get("/api/viz/treemap/summary")
async def api_treemap_summary():
    return node_capacity_treemap.get_summary()


# --- Error rate sparklines ---


@router.post("/api/viz/sparklines/analyze")
async def api_sparklines_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, error_rate_sparkline.analyze)


@router.get("/api/viz/sparklines/data")
async def api_sparklines_data():
    return error_rate_sparkline.get_sparklines()


@router.get("/api/viz/sparklines/summary")
async def api_sparklines_summary():
    return error_rate_sparkline.get_summary()


# --- Namespace cost sunburst ---


@router.post("/api/viz/cost-sunburst/analyze")
async def api_cost_sunburst_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, namespace_cost_sunburst.analyze)


@router.get("/api/viz/cost-sunburst/data")
async def api_cost_sunburst_data():
    return namespace_cost_sunburst.get_sunburst()


@router.get("/api/viz/cost-sunburst/summary")
async def api_cost_sunburst_summary():
    return namespace_cost_sunburst.get_summary()


# --- Pod lifecycle Sankey ---


@router.post("/api/viz/sankey/analyze")
async def api_sankey_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, pod_lifecycle_sankey.analyze)


@router.get("/api/viz/sankey/data")
async def api_sankey_data():
    return pod_lifecycle_sankey.get_sankey()


@router.get("/api/viz/sankey/summary")
async def api_sankey_summary():
    return pod_lifecycle_sankey.get_summary()


# --- Cluster health radar ---


@router.post("/api/viz/radar/analyze")
async def api_radar_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, cluster_health_radar.analyze)


@router.get("/api/viz/radar/data")
async def api_radar_data():
    return cluster_health_radar.get_radar()


@router.get("/api/viz/radar/summary")
async def api_radar_summary():
    return cluster_health_radar.get_summary()


# --- Traffic flow chord diagram ---


@router.post("/api/viz/chord/analyze")
async def api_chord_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, traffic_flow_chord.analyze)


@router.get("/api/viz/chord/data")
async def api_chord_data():
    return traffic_flow_chord.get_chord()


@router.get("/api/viz/chord/summary")
async def api_chord_summary():
    return traffic_flow_chord.get_summary()


# --- Incident burn rate ---


@router.post("/api/viz/burn-rate/analyze")
async def api_burn_rate_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, incident_burn_rate.analyze)


@router.get("/api/viz/burn-rate/data")
async def api_burn_rate_data():
    return incident_burn_rate.get_burn_rate()


@router.get("/api/viz/burn-rate/summary")
async def api_burn_rate_summary():
    return incident_burn_rate.get_summary()


# --- Node pressure timeline ---


@router.post("/api/viz/node-pressure/analyze")
async def api_node_pressure_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, node_pressure_timeline.analyze)


@router.get("/api/viz/node-pressure/timeline")
async def api_node_pressure_timeline():
    return {"timeline": node_pressure_timeline.get_timeline()}


@router.get("/api/viz/node-pressure/summary")
async def api_node_pressure_summary():
    return node_pressure_timeline.get_summary()


# --- RBAC permission sunburst ---


@router.post("/api/viz/rbac-sunburst/analyze")
async def api_rbac_sunburst_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, rbac_permission_sunburst.analyze)


@router.get("/api/viz/rbac-sunburst/data")
async def api_rbac_sunburst_data():
    return rbac_permission_sunburst.get_sunburst()


@router.get("/api/viz/rbac-sunburst/summary")
async def api_rbac_sunburst_summary():
    return rbac_permission_sunburst.get_summary()


# --- Pod scheduling waterfall ---


@router.post("/api/viz/waterfall/analyze")
async def api_waterfall_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, pod_scheduling_waterfall.analyze)


@router.get("/api/viz/waterfall/data")
async def api_waterfall_data():
    return {"waterfall": pod_scheduling_waterfall.get_waterfall()}


@router.get("/api/viz/waterfall/summary")
async def api_waterfall_summary():
    return pod_scheduling_waterfall.get_summary()


# --- Config drift timeline ---


@router.post("/api/viz/config-drift/analyze")
async def api_config_drift_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, config_drift_timeline.analyze)


@router.get("/api/viz/config-drift/timeline")
async def api_config_drift_timeline():
    return {"timeline": config_drift_timeline.get_timeline()}


@router.get("/api/viz/config-drift/summary")
async def api_config_drift_summary():
    return config_drift_timeline.get_summary()


# --- Cluster comparison radar ---


@router.post("/api/viz/cluster-radar/analyze")
async def api_cluster_radar_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, cluster_comparison_radar.analyze)


@router.get("/api/viz/cluster-radar/data")
async def api_cluster_radar_data():
    return cluster_comparison_radar.get_radar()


@router.get("/api/viz/cluster-radar/summary")
async def api_cluster_radar_summary():
    return cluster_comparison_radar.get_summary()


# --- Workload scaling timeline ---


@router.post("/api/viz/scaling-timeline/analyze")
async def api_scaling_timeline_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, workload_scaling_timeline.analyze)


@router.get("/api/viz/scaling-timeline/data")
async def api_scaling_timeline_data():
    return workload_scaling_timeline.get_timelines()


@router.get("/api/viz/scaling-timeline/summary")
async def api_scaling_timeline_summary():
    return workload_scaling_timeline.get_summary()


# --- DNS query flow ---


@router.post("/api/viz/dns-flow/analyze")
async def api_dns_flow_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, dns_query_flow.analyze)


@router.get("/api/viz/dns-flow/graph")
async def api_dns_flow_graph():
    return dns_query_flow.get_graph()


@router.get("/api/viz/dns-flow/summary")
async def api_dns_flow_summary():
    return dns_query_flow.get_summary()


# --- Certificate expiry timeline ---


@router.post("/api/viz/cert-expiry/analyze")
async def api_cert_expiry_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, certificate_expiry_timeline.analyze)


@router.get("/api/viz/cert-expiry/timeline")
async def api_cert_expiry_timeline():
    return {"timeline": certificate_expiry_timeline.get_timeline()}


@router.get("/api/viz/cert-expiry/summary")
async def api_cert_expiry_summary():
    return certificate_expiry_timeline.get_summary()


# --- API server latency histogram ---


@router.post("/api/viz/api-latency/analyze")
async def api_latency_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, api_server_latency_histogram.analyze)


@router.get("/api/viz/api-latency/histogram")
async def api_latency_histogram():
    return api_server_latency_histogram.get_histogram()


@router.get("/api/viz/api-latency/summary")
async def api_latency_summary():
    return api_server_latency_histogram.get_summary()


# --- Resource utilization gauges ---


@router.post("/api/viz/gauges/analyze")
async def api_gauges_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, resource_utilization_gauge.analyze)


@router.get("/api/viz/gauges/data")
async def api_gauges_data():
    return {"gauges": resource_utilization_gauge.get_gauges()}


@router.get("/api/viz/gauges/summary")
async def api_gauges_summary():
    return resource_utilization_gauge.get_summary()


# --- Deployment timeline Gantt ---


@router.post("/api/viz/gantt/analyze")
async def api_gantt_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, deployment_timeline_gantt.analyze)


@router.get("/api/viz/gantt/data")
async def api_gantt_data():
    return {"gantt": deployment_timeline_gantt.get_gantt()}


@router.get("/api/viz/gantt/summary")
async def api_gantt_summary():
    return deployment_timeline_gantt.get_summary()


# --- SLA breach calendar heatmap ---


@router.post("/api/viz/sla-calendar/analyze")
async def api_sla_calendar_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, sla_breach_calendar.analyze)


@router.get("/api/viz/sla-calendar/data")
async def api_sla_calendar_data():
    return {"calendar": sla_breach_calendar.get_calendar()}


@router.get("/api/viz/sla-calendar/summary")
async def api_sla_calendar_summary():
    return sla_breach_calendar.get_summary()


# --- Alert correlation matrix ---


@router.post("/api/viz/alert-matrix/analyze")
async def api_alert_matrix_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, alert_correlation_matrix.analyze)


@router.get("/api/viz/alert-matrix/data")
async def api_alert_matrix_data():
    return alert_correlation_matrix.get_matrix()


@router.get("/api/viz/alert-matrix/summary")
async def api_alert_matrix_summary():
    return alert_correlation_matrix.get_summary()


# --- Container image graph ---


@router.post("/api/viz/image-graph/analyze")
async def api_image_graph_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, container_image_graph.analyze)


@router.get("/api/viz/image-graph/data")
async def api_image_graph_data():
    return container_image_graph.get_graph()


@router.get("/api/viz/image-graph/summary")
async def api_image_graph_summary():
    return container_image_graph.get_summary()


# --- Workload dependency force graph ---


@router.post("/api/viz/force-graph/analyze")
async def api_force_graph_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, workload_dependency_force_graph.analyze)


@router.get("/api/viz/force-graph/data")
async def api_force_graph_data():
    return workload_dependency_force_graph.get_graph()


@router.get("/api/viz/force-graph/summary")
async def api_force_graph_summary():
    return workload_dependency_force_graph.get_summary()


# --- Namespace resource donut ---


@router.post("/api/viz/donut/analyze")
async def api_donut_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, namespace_resource_donut.analyze)


@router.get("/api/viz/donut/data")
async def api_donut_data():
    return namespace_resource_donut.get_donuts()


@router.get("/api/viz/donut/summary")
async def api_donut_summary():
    return namespace_resource_donut.get_summary()


# --- Replica distribution bubble chart ---


@router.post("/api/viz/bubble/analyze")
async def api_bubble_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, replica_distribution_bubble.analyze)


@router.get("/api/viz/bubble/data")
async def api_bubble_data():
    return {"bubbles": replica_distribution_bubble.get_bubbles()}


@router.get("/api/viz/bubble/summary")
async def api_bubble_summary():
    return replica_distribution_bubble.get_summary()


# --- PV capacity stacked bar ---


@router.post("/api/viz/pv-bar/analyze")
async def api_pv_bar_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, pv_capacity_stacked_bar.analyze)


@router.get("/api/viz/pv-bar/data")
async def api_pv_bar_data():
    return pv_capacity_stacked_bar.get_stacked_bar()


@router.get("/api/viz/pv-bar/summary")
async def api_pv_bar_summary():
    return pv_capacity_stacked_bar.get_summary()


# ========== MODERNIZED VISUALIZATIONS ==========

# --- Resource Flamegraph ---


@router.post("/api/viz/flamegraph/analyze")
async def api_flamegraph_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, resource_flamegraph.analyze)


@router.get("/api/viz/flamegraph/data")
async def api_flamegraph_data():
    return resource_flamegraph.get_flamegraph()


@router.get("/api/viz/flamegraph/summary")
async def api_flamegraph_summary():
    return resource_flamegraph.get_summary()


# --- Pod Status Waffle Chart ---


@router.post("/api/viz/waffle/analyze")
async def api_waffle_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, pod_status_waffle.analyze)


@router.get("/api/viz/waffle/data")
async def api_waffle_data():
    return pod_status_waffle.get_waffle()


@router.get("/api/viz/waffle/summary")
async def api_waffle_summary():
    return pod_status_waffle.get_summary()


# --- Latency Ridgeline Plot ---


@router.post("/api/viz/ridgeline/analyze")
async def api_ridgeline_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, latency_ridgeline.analyze)


@router.get("/api/viz/ridgeline/data")
async def api_ridgeline_data():
    return {"ridgeline": latency_ridgeline.get_ridgeline()}


@router.get("/api/viz/ridgeline/summary")
async def api_ridgeline_summary():
    return latency_ridgeline.get_summary()


# --- Resource Parallel Coordinates ---


@router.post("/api/viz/parallel-coords/analyze")
async def api_parallel_coords_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, resource_parallel_coordinates.analyze)


@router.get("/api/viz/parallel-coords/data")
async def api_parallel_coords_data():
    return resource_parallel_coordinates.get_parallel_coords()


@router.get("/api/viz/parallel-coords/summary")
async def api_parallel_coords_summary():
    return resource_parallel_coordinates.get_summary()


# --- Event Stream Graph ---


@router.post("/api/viz/stream/analyze")
async def api_stream_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, event_stream_graph.analyze)


@router.get("/api/viz/stream/data")
async def api_stream_data():
    return event_stream_graph.get_stream()


@router.get("/api/viz/stream/summary")
async def api_stream_summary():
    return event_stream_graph.get_summary()


# --- Request Rate Hexbin ---


@router.post("/api/viz/hexbin/analyze")
async def api_hexbin_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, request_rate_hexbin.analyze)


@router.get("/api/viz/hexbin/data")
async def api_hexbin_data():
    return request_rate_hexbin.get_hexbin()


@router.get("/api/viz/hexbin/summary")
async def api_hexbin_summary():
    return request_rate_hexbin.get_summary()


# --- Radial Bar Activity ---


@router.post("/api/viz/radial/analyze")
async def api_radial_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, radial_bar_activity.analyze)


@router.get("/api/viz/radial/data")
async def api_radial_data():
    return radial_bar_activity.get_radial()


@router.get("/api/viz/radial/summary")
async def api_radial_summary():
    return radial_bar_activity.get_summary()


# --- Node Network Adjacency Matrix ---


@router.post("/api/viz/node-matrix/analyze")
async def api_node_matrix_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, node_network_matrix.analyze)


@router.get("/api/viz/node-matrix/data")
async def api_node_matrix_data():
    return node_network_matrix.get_matrix()


@router.get("/api/viz/node-matrix/summary")
async def api_node_matrix_summary():
    return node_network_matrix.get_summary()


# --- Compliance Lollipop Chart ---


@router.post("/api/viz/lollipop/analyze")
async def api_lollipop_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, compliance_lollipop.analyze)


@router.get("/api/viz/lollipop/data")
async def api_lollipop_data():
    return {"lollipop": compliance_lollipop.get_lollipop()}


@router.get("/api/viz/lollipop/summary")
async def api_lollipop_summary():
    return compliance_lollipop.get_summary()


# --- Pod Age Violin Plot ---


@router.post("/api/viz/violin/analyze")
async def api_violin_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, pod_age_distribution.analyze)


@router.get("/api/viz/violin/data")
async def api_violin_data():
    return {"violins": pod_age_distribution.get_violins()}


@router.get("/api/viz/violin/summary")
async def api_violin_summary():
    return pod_age_distribution.get_summary()


# --- Namespace Circle Pack ---


@router.post("/api/viz/circle-pack/analyze")
async def api_circle_pack_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, namespace_topology_map.analyze)


@router.get("/api/viz/circle-pack/data")
async def api_circle_pack_data():
    return namespace_topology_map.get_circle_pack()


@router.get("/api/viz/circle-pack/summary")
async def api_circle_pack_summary():
    return namespace_topology_map.get_summary()


# --- Cost Allocation Marimekko ---


@router.post("/api/viz/marimekko/analyze")
async def api_marimekko_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, cost_allocation_marimekko.analyze)


@router.get("/api/viz/marimekko/data")
async def api_marimekko_data():
    return cost_allocation_marimekko.get_marimekko()


@router.get("/api/viz/marimekko/summary")
async def api_marimekko_summary():
    return cost_allocation_marimekko.get_summary()


# --- Ingress Traffic Globe ---


@router.post("/api/viz/globe/analyze")
async def api_globe_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, ingress_traffic_globe.analyze)


@router.get("/api/viz/globe/data")
async def api_globe_data():
    return ingress_traffic_globe.get_globe()


@router.get("/api/viz/globe/summary")
async def api_globe_summary():
    return ingress_traffic_globe.get_summary()


# --- Change Impact DAG ---


@router.post("/api/viz/dag/analyze")
async def api_dag_analyze():
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, change_impact_dag.analyze)


@router.get("/api/viz/dag/data")
async def api_dag_data():
    return change_impact_dag.get_dag()


@router.get("/api/viz/dag/summary")
async def api_dag_summary():
    return change_impact_dag.get_summary()
