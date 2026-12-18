import { IOCType } from '../types';

export interface NormalizedResult {
  isValid: boolean;
  type: IOCType | null;
  normalizedValue: string;
  error?: string;
}

const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
const IPV6_REGEX = /^(?:[A-F0-9]{1,4}:){7}[A-F0-9]{1,4}$/i;
const DOMAIN_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/i;
const MD5_REGEX = /^[a-f0-9]{32}$/i;
const SHA1_REGEX = /^[a-f0-9]{40}$/i;
const SHA256_REGEX = /^[a-f0-9]{64}$/i;

/**
 * Neutralizes defanged indicators (e.g., hxxp[://], example[.]com)
 */
export function refangIOC(input: string): string {
  if (!input) return '';
  let refanged = input.trim();
  refanged = refanged.replace(/hxxps?:\/\//i, (match) => match.toLowerCase().replace('hxxp', 'http'));
  refanged = refanged.replace(/\[\.\]/g, '.');
  refanged = refanged.replace(/\(\.\)/g, '.');
  refanged = refanged.replace(/\[:\]/g, ':');
  refanged = refanged.replace(/\[\/\]/g, '/');
  return refanged;
}

/**
 * Safely defangs an indicator for display/sharing (e.g., example[.]com)
 */
export function defangIOC(input: string): string {
  if (!input) return '';
  let defanged = input.trim();
  defanged = defanged.replace(/^http:/i, 'hxxp:');
  defanged = defanged.replace(/^https:/i, 'hxxps:');
  defanged = defanged.replace(/\./g, '[.]');
  return defanged;
}

/**
 * Detects and normalizes an IOC string
 */
export function normalizeIOC(rawInput: string, explicitType?: IOCType): NormalizedResult {
  if (!rawInput || typeof rawInput !== 'string') {
    return { isValid: false, type: null, normalizedValue: '', error: 'Input cannot be empty' };
  }

  const cleaned = refangIOC(rawInput.trim());

  // Check MD5
  if ((!explicitType || explicitType === 'MD5') && MD5_REGEX.test(cleaned)) {
    return { isValid: true, type: 'MD5', normalizedValue: cleaned.toLowerCase() };
  }

  // Check SHA1
  if ((!explicitType || explicitType === 'SHA1') && SHA1_REGEX.test(cleaned)) {
    return { isValid: true, type: 'SHA1', normalizedValue: cleaned.toLowerCase() };
  }

  // Check SHA256
  if ((!explicitType || explicitType === 'SHA256') && SHA256_REGEX.test(cleaned)) {
    return { isValid: true, type: 'SHA256', normalizedValue: cleaned.toLowerCase() };
  }

  // Check IPv4
  if ((!explicitType || explicitType === 'IPv4') && IPV4_REGEX.test(cleaned)) {
    return { isValid: true, type: 'IPv4', normalizedValue: cleaned };
  }

  // Check IPv6
  if ((!explicitType || explicitType === 'IPv6') && (IPV6_REGEX.test(cleaned) || cleaned.includes('::'))) {
    return { isValid: true, type: 'IPv6', normalizedValue: cleaned.toLowerCase() };
  }

  // Check URL (contains protocol or paths)
  if (!explicitType || explicitType === 'URL') {
    try {
      if (cleaned.startsWith('http://') || cleaned.startsWith('https://')) {
        const urlObj = new URL(cleaned);
        return { isValid: true, type: 'URL', normalizedValue: urlObj.toString() };
      }
    } catch {
      // not a valid URL
    }
  }

  // Check Domain
  if ((!explicitType || explicitType === 'Domain') && DOMAIN_REGEX.test(cleaned)) {
    return { isValid: true, type: 'Domain', normalizedValue: cleaned.toLowerCase() };
  }

  if (explicitType) {
    return {
      isValid: false,
      type: explicitType,
      normalizedValue: cleaned,
      error: `Value is not a valid ${explicitType}`
    };
  }

  return {
    isValid: false,
    type: null,
    normalizedValue: cleaned,
    error: 'Unrecognized IOC format. Must be IPv4, IPv6, Domain, URL, MD5, SHA1, or SHA256.'
  };
}
