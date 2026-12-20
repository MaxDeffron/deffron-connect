export type TunnelMode = 'tun' | 'system_proxy' | 'tun_and_proxy';
export type ConnectionState = 'disconnected' | 'connecting' | 'connected' | 'stopping' | 'error';
export type DomainStrategy = 'prefer_ipv4' | 'ipv4_only' | 'prefer_ipv6' | 'as_is';

export interface OpenVPNSettings {
  enabled: boolean;
  gateway_host: string;
  adapter_name: string;
  custom_domains: string[];
  custom_cidrs: string[];
}

export type PerAppMode = 'global' | 'whitelist' | 'blacklist';

export interface AppTargetRule {
  id: string;
  enabled: boolean;
  kind: 'exe' | 'folder';
  name: string;
  value: string;
}

export interface PerAppPreset {
  id: string;
  name: string;
  mode: PerAppMode;
  targets: AppTargetRule[];
}

export interface PerAppSettings {
  mode: PerAppMode;
  targets: AppTargetRule[];
  presets: PerAppPreset[];
  active_preset_id?: string;
}

export interface DiscoveredApp {
  name: string;
  kind: 'exe' | 'folder';
  value: string;
  category: 'game' | 'running' | 'installed' | 'manual';
  icon_data_url?: string;
}

export interface CustomRule {
  id: string;
  enabled: boolean;
  match: 'domain_suffix' | 'domain' | 'ip_cidr';
  value: string;
  outbound: 'proxy' | 'direct' | 'block';
}

export interface RuleOverrides {
  disabled_builtins?: Record<string, string[]>;
  added_items?: Record<string, string[]>;
}

export interface RuleCatalogItem {
  value: string;
  builtin: boolean;
  enabled: boolean;
  kind: 'domain' | 'cidr' | 'process';
  note?: string;
}

export interface RuleCatalogGroup {
  id: string;
  title: string;
  description: string;
  layer: 'dpi' | 'direct' | 'vpn' | 'block';
  effective_route: 'direct_dpi' | 'direct' | 'vpn' | 'block' | 'inactive';
  route_label: string;
  group_enabled: boolean;
  toggle_setting: string;
  item_kind: 'domain' | 'cidr';
  extra_notes?: string[];
  total_count: number;
  active_count: number;
  modified_count: number;
  items: RuleCatalogItem[];
}

export interface DPISettings {
  use_remote_dns?: boolean;
  enabled: boolean;
  preset: string;
  game_filter: 'all' | 'udp' | 'tcp' | 'off';
  ipset_mode: 'loaded' | 'any' | 'none';
  apply_to_vpn_servers: boolean;
  bypass_vpn_for_dpi: boolean;
  auto_fix_fooling_ts: boolean;
  enable_games: boolean;
  enable_discord: boolean;
  enable_youtube: boolean;
  enable_web: boolean;
  custom_domains: string[];
}

export interface DPIPresetInfo {
  id: string;
  label: string;
  file_name: string;
  uses_fooling_ts?: boolean;
}

export interface DPILiveInfo {
  available: boolean;
  running: boolean;
  active_preset?: string;
  game_filter?: string;
  ipset_mode?: string;
  physical_if_idx?: number;
  adapted_ts?: boolean;
  last_error?: string;
}

export interface FailoverSettings {
  mode: 'smart' | 'same_country' | 'priority' | 'manual';
  priority: Record<string, string[]>;
  background_checks: boolean;
  auto_return: boolean;
  notify: boolean;
}

export interface FailoverStatus {
  state: 'idle' | 'checking' | 'switching' | 'waiting' | 'switched';
  from?: string;
  to?: string;
  sequence: number;
}

export interface AppSettings {
  kill_switch: boolean;
  failover: FailoverSettings;
  mode: TunnelMode;
  mixed_port: number;
  clash_api_port: number;
  clash_api_secret: string;
  tun_name: string;
  mtu: number;
  strict_route: boolean;
  remote_dns: string;
  direct_dns: string;
  enable_fake_dns: boolean;
  domain_strategy: DomainStrategy;
  tls_tricks: boolean;
  bypass_lan: boolean;
  block_webrtc: boolean;
  direct_ru: boolean;
  block_foreign_ru_mirrors: boolean;
  log_level: string;
  latency_test_url: string;
  use_service: boolean;
  launch_on_startup?: boolean;
  service_autostart?: boolean;
  dry_run_mode: boolean;
  openvpn: OpenVPNSettings;
  per_app: PerAppSettings;
  dpi: DPISettings;
  rule_overrides?: RuleOverrides;
  custom_rules: CustomRule[];
}

export interface NodeItem {
  id: string;
  tag: string;
  name: string;
  protocol: string;
  server: string;
  port: number;
  last_ping_ms: number;
  tested_at?: string;
}

export interface SubscriptionInfo {
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  expire_unix: number;
}

export type SubClientMode = 'auto' | 'happ' | 'v2raytun' | 'hiddify' | 'mihomo';

export interface Profile {
  id: string;
  name: string;
  url?: string;
  client_mode?: SubClientMode;
  resolved_client?: string;
  updated_at: string;
  update_interval_hours?: number;
  sub_info: SubscriptionInfo;
  nodes: NodeItem[];
}

export interface ServiceStatus {
  installed: boolean;
  running: boolean;
  is_admin: boolean;
  message?: string;
}

export interface TrafficSample {
  up_bps: number;
  down_bps: number;
  up_total: number;
  down_total: number;
}

export interface OpenVPNLiveInfo {
  enabled: boolean;
  adapter_up: boolean;
  interface_name?: string;
  routes_count: number;
  dns_servers?: string[];
  dns_suffixes?: string[];
  driver?: 'tap' | 'dco' | 'other';
  dns_count?: number;
  domains_count?: number;
  guard_state?: 'waiting' | 'unsupported' | 'no_routes' | 'no_dns' | 'ready' | 'unknown' | 'updating';
  guard_routes?: number;
  guard_dns?: number;
}

export interface ExternalIPInfo {
  ip: string;
  country?: string;
  via_vpn: boolean;
}

export interface RuntimeStatus {
  kill_switch_active: boolean;
  kill_switch_unknown?: boolean;
  failover: FailoverStatus;
  state: ConnectionState;
  active_profile_id: string;
  selected_node_tag: string;
  current_resolved?: string;
  mode: TunnelMode;
  started_at?: string;
  last_error?: string;
  traffic: TrafficSample;
  service: ServiceStatus;
  openvpn: OpenVPNLiveInfo;
  dpi: DPILiveInfo;
  sing_box_version: string;
  self_heal_triggered?: string;
  core_warning?: string;
  proxy_warning?: string;
}

export interface LiveConnection {
  id: string;
  network: string;
  type: string;
  host: string;
  dest_ip: string;
  dest_port: string;
  process: string;
  process_path: string;
  rule: string;
  rule_payload: string;
  chains: string[];
  upload: number;
  download: number;
  start: string;
}

export interface LogEntry {
  time: string;
  level: string;
  source: string;
  message: string;
}

export interface HealReport {
  triggered: boolean;
  dry_run: boolean;
  actions: string[];
}
