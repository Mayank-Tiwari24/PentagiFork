import { describe, expect, it } from 'vitest';

import { buildFlowRoEPayload } from './flow-roe';

describe('buildFlowRoEPayload', () => {
    it('returns null when no allow rules are given', () => {
        expect(buildFlowRoEPayload({})).toBeNull();
        expect(buildFlowRoEPayload({ roeDenyHosts: 'admin.example.com' })).toBeNull();
    });

    it('parses hosts, cidrs, ports and window', () => {
        expect(
            buildFlowRoEPayload({
                roeAllowCidrs: '203.0.113.0/24',
                roeAllowHosts: 'app.example.com, *.staging.example.com',
                roeAllowPorts: '80 443',
                roeDenyHosts: 'admin.example.com',
                roeWindowHours: '48',
            }),
        ).toEqual({
            allow_cidrs: ['203.0.113.0/24'],
            allow_hosts: ['app.example.com', '*.staging.example.com'],
            allow_ports: [80, 443],
            deny_hosts: ['admin.example.com'],
            mode: 'safe',
            window_hours: 48,
        });
    });

    it('drops invalid ports and only sends allow_private when set', () => {
        expect(
            buildFlowRoEPayload({
                roeAllowHosts: 'app.example.com',
                roeAllowPorts: '0, 70000, https',
                roeAllowPrivate: true,
            }),
        ).toEqual({ allow_hosts: ['app.example.com'], allow_private: true, mode: 'safe' });
    });
    it('sends fullpower only with acknowledgement flag', () => {
        expect(buildFlowRoEPayload({ roeAllowHosts: 'app.example.com', roeMode: 'fullpower' })).toEqual({
            allow_hosts: ['app.example.com'],
            fullpower_ack: false,
            mode: 'fullpower',
        });
        expect(
            buildFlowRoEPayload({ roeAllowHosts: 'app.example.com', roeFullPowerAck: true, roeMode: 'fullpower' }),
        ).toEqual({ allow_hosts: ['app.example.com'], fullpower_ack: true, mode: 'fullpower' });
    });
});
