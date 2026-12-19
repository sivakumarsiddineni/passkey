import { Component, OnInit, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { Me, PasskeyService } from './passkey.service';

@Component({
  selector: 'app-root',
  imports: [FormsModule, DatePipe],
  templateUrl: './app.html',
  styleUrl: './app.css',
})
export class App implements OnInit {
  private passkeys = inject(PasskeyService);
  supported = this.passkeys.isSupported();
  username = '';
  me = signal<Me | null>(null);
  message = signal('');
  error = signal('');
  busy = signal(false);

  ngOnInit() { this.refresh(); }

  async refresh() {
    try { this.me.set(await this.passkeys.me()); } catch { this.me.set(null); }
  }

  signUp() {
    return this.run(() => this.passkeys.register(this.username), 'Account created with a passkey!');
  }

  signIn() {
    return this.run(() => this.passkeys.login(), 'Signed in with passkey!');
  }

  addPasskey() {
    return this.run(() => this.passkeys.register(), 'Another passkey added!');
  }

  async signOut() {
    await this.passkeys.logout();
    this.me.set(null);
    this.message.set('Signed out');
    this.error.set('');
  }

  private async run(fn: () => Promise<unknown>, ok: string) {
    this.busy.set(true);
    this.error.set('');
    this.message.set('');
    try {
      await fn();
      this.message.set(ok);
      await this.refresh();
    } catch (e: any) {
      this.error.set(
        e instanceof HttpErrorResponse ? e.error?.error ?? e.message
        : e?.name === 'NotAllowedError' ? 'Cancelled or timed out'
        : e?.name === 'InvalidStateError' ? 'This passkey is already registered'
        : e?.message ?? 'Failed');
    } finally {
      this.busy.set(false);
    }
  }
}
