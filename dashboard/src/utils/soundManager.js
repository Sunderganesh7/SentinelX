/**
 * Centralized SentinelX Global Sound Manager (Web Audio API)
 * - Sound ON by default (enabled: true, volume: 100%)
 * - Persists user preferences in localStorage
 * - Respects browser autoplay restrictions (unlocks AudioContext on first user gesture)
 * - Uses DynamicsCompressorNode limiter to prevent clipping/distortion at 100% volume
 * - Deduplicates rapid identical events to prevent duplicate sounds
 */

const STORAGE_ENABLED_KEY = 'sentinelx_sound_enabled';
const STORAGE_VOLUME_KEY = 'sentinelx_sound_volume';
const DEDUPE_MS = 50;

class SoundManager {
  constructor() {
    this.enabled = this._readEnabled();
    this.volume = this._readVolume();
    this.ctx = null;
    this.masterGain = null;
    this.limiter = null;
    this.unlocked = false;
    this.listeners = new Set();
    this.lastPlayed = new Map();
    this._gestureAttached = false;

    if (typeof window !== 'undefined') {
      this._attachUnlockListeners();
    }
  }

  _readEnabled() {
    try {
      const raw = window.localStorage.getItem(STORAGE_ENABLED_KEY);
      if (raw === null) return true;
      return raw === 'true';
    } catch {
      return true;
    }
  }

  _readVolume() {
    try {
      const raw = window.localStorage.getItem(STORAGE_VOLUME_KEY);
      if (raw === null) return 100;
      const num = Number(raw);
      return Number.isFinite(num) ? Math.max(0, Math.min(100, Math.round(num))) : 100;
    } catch {
      return 100;
    }
  }

  _savePrefs() {
    try {
      window.localStorage.setItem(STORAGE_ENABLED_KEY, String(this.enabled));
      window.localStorage.setItem(STORAGE_VOLUME_KEY, String(this.volume));
    } catch {
      // Ignore storage quota / privacy mode errors
    }
  }

  _notify() {
    const snapshot = this.getState();
    this.listeners.forEach((fn) => {
      try {
        fn(snapshot);
      } catch {
        // Ignore subscriber error
      }
    });
  }

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  getState() {
    return {
      enabled: this.enabled,
      volume: this.volume,
      unlocked: this.unlocked,
    };
  }

  _attachUnlockListeners() {
    if (this._gestureAttached) return;
    this._gestureAttached = true;

    const unlock = () => {
      this._ensureContext();
      if (this.ctx && this.ctx.state === 'suspended') {
        this.ctx.resume().then(() => {
          this.unlocked = true;
          this._notify();
        }).catch(() => {});
      } else if (this.ctx && this.ctx.state === 'running') {
        this.unlocked = true;
        this._notify();
      }
    };

    window.addEventListener('pointerdown', unlock, { passive: true });
    window.addEventListener('keydown', unlock, { passive: true });
  }

  _reducedMotion() {
    return (
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    );
  }

  _ensureContext() {
    if (typeof window === 'undefined') return null;
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return null;

    if (!this.ctx) {
      this.ctx = new Ctx();
      this.masterGain = this.ctx.createGain();
      this.limiter = this.ctx.createDynamicsCompressor();

      this.limiter.threshold.setValueAtTime(-8, this.ctx.currentTime);
      this.limiter.knee.setValueAtTime(10, this.ctx.currentTime);
      this.limiter.ratio.setValueAtTime(6, this.ctx.currentTime);
      this.limiter.attack.setValueAtTime(0.003, this.ctx.currentTime);
      this.limiter.release.setValueAtTime(0.1, this.ctx.currentTime);

      this.masterGain.gain.setValueAtTime(this.volume / 100, this.ctx.currentTime);
      this.masterGain.connect(this.limiter);
      this.limiter.connect(this.ctx.destination);
    }

    if (this.ctx.state === 'suspended') {
      this.ctx.resume().then(() => {
        this.unlocked = true;
      }).catch(() => {});
    } else if (this.ctx.state === 'running') {
      this.unlocked = true;
    }

    return this.ctx;
  }

  setEnabled(next) {
    this.enabled = Boolean(next);
    this._savePrefs();
    this._notify();
    if (this.enabled) {
      this.play('success', { force: true });
    }
  }

  toggleEnabled() {
    this.setEnabled(!this.enabled);
  }

  setVolume(val) {
    const clamped = Math.max(0, Math.min(100, Math.round(Number(val) || 0)));
    this.volume = clamped;
    if (this.masterGain && this.ctx) {
      this.masterGain.gain.setValueAtTime(clamped / 100, this.ctx.currentTime);
    }
    this._savePrefs();
    this._notify();
  }

  _scheduleTone(ctx, { freq, endFreq, delay = 0, duration = 0.08, peak = 0.28, type = 'sine' }) {
    const start = ctx.currentTime + delay;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();

    osc.type = type;
    osc.frequency.setValueAtTime(freq, start);
    if (endFreq && endFreq !== freq) {
      osc.frequency.exponentialRampToValueAtTime(endFreq, start + duration);
    }

    const safePeak = Math.max(0.01, Math.min(0.45, peak));
    gain.gain.setValueAtTime(0.0001, start);
    gain.gain.linearRampToValueAtTime(safePeak, start + 0.01);
    gain.gain.exponentialRampToValueAtTime(0.0001, start + duration);

    osc.connect(gain);
    gain.connect(this.masterGain);

    osc.start(start);
    osc.stop(start + duration + 0.015);
  }

  play(soundType = 'click', options = {}) {
    if (!options.force && !this.enabled) return;
    if (this.volume <= 0) return;
    if (this._reducedMotion()) return;

    const nowMs = performance.now();
    const prevMs = this.lastPlayed.get(soundType) || 0;
    if (nowMs - prevMs < DEDUPE_MS) return;
    this.lastPlayed.set(soundType, nowMs);

    try {
      const ctx = this._ensureContext();
      if (!ctx || !this.masterGain) return;
      this.masterGain.gain.setValueAtTime(this.volume / 100, ctx.currentTime);

      switch (soundType) {
        case 'sidebar':
          this._scheduleTone(ctx, { freq: 580, endFreq: 740, duration: 0.065, peak: 0.26, type: 'sine' });
          break;
        case 'navigate':
          this._scheduleTone(ctx, { freq: 480, endFreq: 640, duration: 0.08, peak: 0.28, type: 'sine' });
          this._scheduleTone(ctx, { freq: 640, endFreq: 760, delay: 0.055, duration: 0.075, peak: 0.22, type: 'sine' });
          break;
        case 'click':
          this._scheduleTone(ctx, { freq: 420, endFreq: 330, duration: 0.048, peak: 0.24, type: 'triangle' });
          break;
        case 'tab':
          this._scheduleTone(ctx, { freq: 660, endFreq: 790, duration: 0.055, peak: 0.22, type: 'sine' });
          break;
        case 'expand':
          this._scheduleTone(ctx, { freq: 380, endFreq: 520, duration: 0.075, peak: 0.24, type: 'sine' });
          break;
        case 'stage':
          this._scheduleTone(ctx, { freq: 500, endFreq: 750, duration: 0.09, peak: 0.28, type: 'triangle' });
          break;
        case 'step':
          this._scheduleTone(ctx, { freq: 440, endFreq: 587, duration: 0.09, peak: 0.28, type: 'triangle' });
          break;
        case 'complete':
          this._scheduleTone(ctx, { freq: 523.25, delay: 0, duration: 0.08, peak: 0.26, type: 'sine' });
          this._scheduleTone(ctx, { freq: 659.25, delay: 0.07, duration: 0.08, peak: 0.26, type: 'sine' });
          this._scheduleTone(ctx, { freq: 783.99, delay: 0.14, duration: 0.12, peak: 0.30, type: 'sine' });
          break;
        case 'success':
          this._scheduleTone(ctx, { freq: 523.25, delay: 0, duration: 0.07, peak: 0.26, type: 'sine' });
          this._scheduleTone(ctx, { freq: 783.99, delay: 0.06, duration: 0.1, peak: 0.28, type: 'sine' });
          break;
        case 'warning':
          this._scheduleTone(ctx, { freq: 440, delay: 0, duration: 0.09, peak: 0.30, type: 'triangle' });
          this._scheduleTone(ctx, { freq: 392, delay: 0.11, duration: 0.11, peak: 0.28, type: 'triangle' });
          break;
        case 'critical':
          this._scheduleTone(ctx, { freq: 660, delay: 0, duration: 0.085, peak: 0.34, type: 'sawtooth' });
          this._scheduleTone(ctx, { freq: 880, delay: 0.095, duration: 0.095, peak: 0.34, type: 'sawtooth' });
          this._scheduleTone(ctx, { freq: 660, delay: 0.20, duration: 0.12, peak: 0.30, type: 'triangle' });
          break;
        case 'error':
          this._scheduleTone(ctx, { freq: 300, endFreq: 205, duration: 0.13, peak: 0.30, type: 'triangle' });
          break;
        default:
          this._scheduleTone(ctx, { freq: 460, endFreq: 520, duration: 0.06, peak: 0.22, type: 'sine' });
      }
    } catch {
      // Ignore audio errors gracefully
    }
  }
}

export const soundManager = new SoundManager();
export default soundManager;
