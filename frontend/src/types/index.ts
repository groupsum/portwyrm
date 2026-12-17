export type HostType = 'proxy' | 'redirect' | '404' | 'stream';

export type AdministrativeState = 'enabled' | 'disabled';
export type DeploymentState = 'pending' | 'applying' | 'applied' | 'failed' | 'drifted' | 'rolled_back';
export type ReachabilityState = 'unknown' | 'probing' | 'online' | 'offline' | 'stale';
export type ResourceProvenanceKind = 'human' | 'automation' | 'system' | 'unassigned';
export type HostProvenanceKind = ResourceProvenanceKind;

export type HostStatus =
  | 'online'
  | 'offline'
  | 'probing'
  | 'stale'
  | 'applying'
  | 'pending'
  | 'disabled'
  | 'degraded'
  | 'failed'
  | 'rolled_back'
  | 'rolledback'
  | 'drifted'
  | 'unknown';

export interface Host {
  id: string;
  ownerId: string;
  ownerName: string;
  provenanceKind: HostProvenanceKind;
  managedBy: string | null;
  type: HostType;
  source: string; // domain names or port (e.g., 'app.example.com' or 'TCP :5432')
  destination: string; // Upstream scheme/host/port, Redirect target, "Returns 404", or stream target
  sslId: string | null;
  sslName: string;
  accessListId: string | null;
  accessListIds: string[];
  accessListName: string;
  status: HostStatus;
  administrativeState: AdministrativeState;
  deploymentState: DeploymentState;
  reachabilityState: ReachabilityState;
  checkedAt: number | null;
  latencyMs: number | null;
  httpStatus: number | null;
  probePhase: string | null;
  probeError: string | null;
  created: string; // ISO String
  modified: string; // ISO String
  websocket: boolean;
  caching: boolean;
  blockExploits: boolean;
  http2: boolean;
  tlsKeyExchange?: {policy: string; groups?: string[]};
  forwardSsl: boolean;
  lastError: string | null;
  activeGeneration: number;
  forceHttps?: boolean;
  hsts?: boolean;
  hstsSubdomains?: boolean;
  customNginxConfig?: string;
}

export type CertificateStatus =
  | 'valid'
  | 'expiring_soon'
  | 'expired'
  | 'issuing'
  | 'renewal_scheduled'
  | 'renewal_failed'
  | 'validation_failed'
  | 'not_assigned';

export interface Certificate {
  id: string;
  name: string;
  domains: string[];
  provider: "Let's Encrypt" | 'Custom Upload';
  ownerName: string;
  provenanceKind: ResourceProvenanceKind;
  managedBy: string | null;
  status: CertificateStatus;
  expiration: string; // ISO String
  autoRenewal: boolean;
  lastRenewal: string | null; // ISO String
  created: string; // ISO String
  modified: string; // ISO String
}

export interface BasicAuthUser {
  username: string;
  passwordHint: string;
}

export interface IpRule {
  type: 'allow' | 'deny';
  subnet: string;
}

export interface AccessList {
  id: string;
  name: string;
  ownerName: string;
  usersCount: number;
  rulesCount: number;
  policyComposition: 'satisfy_all' | 'satisfy_any';
  forwardHeader: boolean;
  created: string; // ISO String
  modified: string; // ISO String
  identityIds: string[];
  users: BasicAuthUser[];
  rules: IpRule[];
}

export type UserRole = 'Administrator' | 'Operator' | 'Viewer';

export type PermissionAction = 'create' | 'read' | 'update' | 'delete' | 'download';
export type PermissionResource = 'proxy_hosts' | 'redirection_hosts' | 'dead_hosts' | 'streams' | 'access_lists' | 'certificates';
export type CrudPermission = Record<Exclude<PermissionAction, 'download'>, boolean> & {download?: boolean};
export type UserPermissions = Record<PermissionResource, CrudPermission>;

export interface User {
  id: string;
  displayName: string;
  username: string;
  email: string;
  password: string;
  role: UserRole;
  visibility: 'all' | 'owned';
  permissions: UserPermissions;
  mfa: boolean;
  status: 'Active' | 'Disabled';
  lastActivity: string; // ISO String
  created: string; // ISO String
  modified: string; // ISO String
}

export interface AccessToken {
  id: string;
  name: string;
  userId: string;
  scopes: string[];
  createdAt: number;
  expiresAt: number | null;
  lastUsedAt: number | null;
  revokedAt: number | null;
}

export interface CreatedAccessToken extends AccessToken {
  token: string;
}

export interface AuditLog {
  id: string;
  timestamp: string; // ISO String
  actor: string; // e.g., '@alex'
  executor: string | null;
  action: string; // e.g., 'Create Host'
  resource: string; // e.g., 'app.example.com'
  outcome: 'Success' | 'Failure' | 'Rolled Back';
  summary: string;
  details: string; // detailed changes, Nginx config files, or raw logs
}

export interface HostConfigVersion {
  id: string;
  hostId: string;
  version: number;
  timestamp: string;
  actor: string;
  generation: string;
  config: string;
}

export interface SystemHealth {
  nginxState: 'Active' | 'Reloading' | 'Degraded' | 'Stopped';
  activeConnections: number | null;
  reading: number | null;
  writing: number | null;
  waiting: number | null;
  version: string;
  databaseBackend: string;
  currentGeneration: string | null;
  driftDetected: boolean;
  pendingApplies: number;
  schedulerState: 'Active' | 'Idling' | 'Running Job';
}
