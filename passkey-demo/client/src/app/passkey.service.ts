import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { firstValueFrom } from 'rxjs';
import { startRegistration, startAuthentication, browserSupportsWebAuthn } from '@simplewebauthn/browser';

export interface Me {
  user: { id: string; username: string };
  passkeys: { id: string; createdAt: string; transports?: string[] }[];
}

@Injectable({ providedIn: 'root' })
export class PasskeyService {
  private http = inject(HttpClient);

  isSupported() { return browserSupportsWebAuthn(); }

  me() { return firstValueFrom(this.http.get<Me>('/api/me')); }

  logout() { return firstValueFrom(this.http.post('/api/logout', {})); }

  // username is only needed for a brand-new account; omit when signed in (adds another passkey)
  async register(username?: string) {
    const optionsJSON = await firstValueFrom(this.http.post<any>('/api/register/options', { username }));
    const attestation = await startRegistration({ optionsJSON });
    return firstValueFrom(this.http.post('/api/register/verify', attestation));
  }

  async login() {
    const optionsJSON = await firstValueFrom(this.http.post<any>('/api/login/options', {}));
    const assertion = await startAuthentication({ optionsJSON });
    return firstValueFrom(this.http.post('/api/login/verify', assertion));
  }
}
