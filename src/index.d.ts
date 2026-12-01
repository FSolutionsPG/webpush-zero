export interface PushKeys { p256dh: string; auth: string }
export interface PushSubscription { endpoint: string; keys: PushKeys }
export interface VapidKeys { privateKey: JsonWebKey; publicKey: string }
export type Urgency = 'very-low' | 'low' | 'normal' | 'high';

export function encrypt(
  keys: PushKeys,
  payload: string | Uint8Array,
  options?: { senderPrivateKey?: string | null; salt?: Uint8Array },
): Buffer;
export function generateVapidKeys(): VapidKeys;
export function loadOrCreateVapidKeys(file: string): VapidKeys;
export function vapidHeaders(args: {
  endpoint: string; subject: string; keys: VapidKeys; ttl?: number; urgency?: Urgency;
}): Record<string, string>;
export const DEFAULT_PUSH_SERVICES: RegExp[];
export function isAllowedEndpoint(url: string, allowlist?: RegExp[], extraOrigins?: string[]): boolean;
export function sendNotification(
  subscription: PushSubscription,
  payload: unknown,
  options: {
    subject: string; keys: VapidKeys; ttl?: number; urgency?: Urgency; timeout?: number;
    allowlist?: RegExp[] | false; extraOrigins?: string[];
  },
): Promise<number>;
