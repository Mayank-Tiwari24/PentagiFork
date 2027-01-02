import { api } from './axios';

export interface FlowRoEFormValues {
    roeAllowCidrs?: string;
    roeAllowHosts?: string;
    roeAllowPorts?: string;
    roeAllowPrivate?: boolean;
    roeDenyCidrs?: string;
    roeDenyHosts?: string;
    roeFullPowerAck?: boolean;
    roeMode?: string;
    roeWindowHours?: string;
}

/**
 * Rules of Engagement (RoE) for a flow: the machine-enforced scope boundary
 * the backend scope gate checks before any target-touching tool runs.
 * Mirrors backend/pkg/scope.RoE JSON.
 */
export interface FlowRoEPayload {
    allow_cidrs?: string[];
    allow_hosts?: string[];
    allow_ports?: number[];
    allow_private?: boolean;
    deny_cidrs?: string[];
    deny_hosts?: string[];
    fullpower_ack?: boolean;
    mode?: 'fullpower' | 'safe';
    window_hours?: number;
}

const splitList = (value?: string): string[] =>
    (value ?? '')
        .split(/[\s,]+/)
        .map((item) => item.trim())
        .filter(Boolean);

/**
 * Builds the RoE payload from form values, or null when the operator left
 * every allow field empty (no RoE provisioned; env fallback applies).
 */
export function buildFlowRoEPayload(values: FlowRoEFormValues): FlowRoEPayload | null {
    const allowHosts = splitList(values.roeAllowHosts);
    const allowCidrs = splitList(values.roeAllowCidrs);

    if (allowHosts.length === 0 && allowCidrs.length === 0) {
        return null;
    }

    const payload: FlowRoEPayload = {};

    if (allowHosts.length > 0) {
        payload.allow_hosts = allowHosts;
    }

    if (allowCidrs.length > 0) {
        payload.allow_cidrs = allowCidrs;
    }

    const denyHosts = splitList(values.roeDenyHosts);

    if (denyHosts.length > 0) {
        payload.deny_hosts = denyHosts;
    }

    const denyCidrs = splitList(values.roeDenyCidrs);

    if (denyCidrs.length > 0) {
        payload.deny_cidrs = denyCidrs;
    }

    const ports = splitList(values.roeAllowPorts)
        .map((port) => Number.parseInt(port, 10))
        .filter((port) => Number.isInteger(port) && port >= 1 && port <= 65535);

    if (ports.length > 0) {
        payload.allow_ports = ports;
    }

    const windowHours = Number.parseInt(values.roeWindowHours ?? '', 10);

    if (Number.isInteger(windowHours) && windowHours > 0) {
        payload.window_hours = windowHours;
    }

    if (values.roeAllowPrivate) {
        payload.allow_private = true;
    }

    // Attack mode: safe is the default and is sent explicitly so the
    // stored RoE records the operator's choice. Full power is only sent
    // with the acknowledgement; without it the backend refuses the RoE.
    if (values.roeMode === 'fullpower') {
        payload.mode = 'fullpower';
        payload.fullpower_ack = values.roeFullPowerAck === true;
    } else {
        payload.mode = 'safe';
    }

    return payload;
}

/** Stores a new immutable RoE version for the flow. */
export async function saveFlowRoE(flowId: string, payload: FlowRoEPayload): Promise<void> {
    await api.post(`/flows/${flowId}/roe`, payload);
}
