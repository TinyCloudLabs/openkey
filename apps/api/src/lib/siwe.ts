import { randomBytes } from 'node:crypto';
import { ParsedMessage, parseIntegerNumber } from '@spruceid/siwe-parser';

export interface SiweMessageFields {
  scheme?: string;
  domain: string;
  address: string;
  statement?: string;
  uri: string;
  version: string;
  chainId: number;
  nonce: string;
  issuedAt?: string;
  expirationTime?: string;
  notBefore?: string;
  requestId?: string;
  resources?: string[];
}

export function generateNonce(): string {
  return randomBytes(12).toString('hex');
}

export class SiweMessage implements SiweMessageFields {
  scheme?: string;
  domain: string;
  address: string;
  statement?: string;
  uri: string;
  version: string;
  chainId: number;
  nonce: string;
  issuedAt?: string;
  expirationTime?: string;
  notBefore?: string;
  requestId?: string;
  resources?: string[];

  constructor(param: string | Partial<SiweMessageFields>) {
    if (typeof param === 'string') {
      const parsed = new ParsedMessage(param);
      this.scheme = parsed.scheme;
      this.domain = parsed.domain;
      this.address = parsed.address;
      this.statement = parsed.statement;
      this.uri = parsed.uri;
      this.version = parsed.version;
      this.nonce = parsed.nonce;
      this.issuedAt = parsed.issuedAt;
      this.expirationTime = parsed.expirationTime;
      this.notBefore = parsed.notBefore;
      this.requestId = parsed.requestId;
      this.chainId = parsed.chainId;
      this.resources = parsed.resources;
      return;
    }

    this.scheme = param?.scheme;
    this.domain = param.domain as string;
    this.address = param.address as string;
    this.statement = param?.statement;
    this.uri = param.uri as string;
    this.version = param.version as string;
    this.chainId = typeof param.chainId === 'string' ? parseIntegerNumber(param.chainId) : (param.chainId as number);
    this.nonce = param?.nonce || generateNonce();
    this.issuedAt = param?.issuedAt;
    this.expirationTime = param?.expirationTime;
    this.notBefore = param?.notBefore;
    this.requestId = param?.requestId;
    this.resources = param?.resources;

    new ParsedMessage(this.prepareMessage());
  }

  toMessage(): string {
    const headerPrefix = this.scheme ? `${this.scheme}://${this.domain}` : this.domain;
    const header = `${headerPrefix} wants you to sign in with your Ethereum account:`;
    const uriField = `URI: ${this.uri}`;
    let prefix = [header, this.address].join('\n');
    const versionField = `Version: ${this.version}`;

    if (!this.nonce) {
      this.nonce = generateNonce();
    }

    const chainField = 'Chain ID: ' + this.chainId || '1';
    const nonceField = `Nonce: ${this.nonce}`;
    const suffixArray = [uriField, versionField, chainField, nonceField];

    this.issuedAt = this.issuedAt || new Date().toISOString();
    suffixArray.push(`Issued At: ${this.issuedAt}`);

    if (this.expirationTime) {
      suffixArray.push(`Expiration Time: ${this.expirationTime}`);
    }
    if (this.notBefore) {
      suffixArray.push(`Not Before: ${this.notBefore}`);
    }
    if (this.requestId) {
      suffixArray.push(`Request ID: ${this.requestId}`);
    }
    if (this.resources) {
      suffixArray.push(['Resources:', ...this.resources.map((resource) => `- ${resource}`)].join('\n'));
    }

    const suffix = suffixArray.join('\n');
    prefix = [prefix, this.statement].join('\n\n');
    if (this.statement !== undefined) {
      prefix += '\n';
    }
    return [prefix, suffix].join('\n');
  }

  prepareMessage(): string {
    return this.toMessage();
  }
}
