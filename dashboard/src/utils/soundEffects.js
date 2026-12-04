/**
 * Compatibility wrapper delegating to the centralized soundManager.
 */
import soundManager from './soundManager';

export function playSelectTone() {
  soundManager.play('stage');
}

export function playStepTone() {
  soundManager.play('step');
}
