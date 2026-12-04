import { useState, useEffect, useRef } from 'react';
import { Volume2, VolumeX, SlidersHorizontal } from 'lucide-react';
import soundManager from '../utils/soundManager';

export default function GlobalSoundControl() {
  const [state, setState] = useState(() => soundManager.getState());
  const [popoverOpen, setPopoverOpen] = useState(false);
  const wrapRef = useRef(null);

  useEffect(() => {
    return soundManager.subscribe(setState);
  }, []);

  useEffect(() => {
    if (!popoverOpen) return undefined;
    const onDocClick = (e) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target)) {
        setPopoverOpen(false);
      }
    };
    const onKeyDown = (e) => {
      if (e.key === 'Escape') setPopoverOpen(false);
    };
    document.addEventListener('mousedown', onDocClick);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [popoverOpen]);

  return (
    <div className="global-sound-wrap" ref={wrapRef}>
      <button
        type="button"
        className={`global-sound-btn ${state.enabled ? 'on' : 'off'}`}
        onClick={() => soundManager.toggleEnabled()}
        aria-pressed={state.enabled}
        title={state.enabled ? 'Mute SentinelX UI sounds' : 'Enable SentinelX UI sounds'}
      >
        {state.enabled ? <Volume2 size={14} aria-hidden="true" /> : <VolumeX size={14} aria-hidden="true" />}
        <span>{state.enabled ? `SOUND ON · ${state.volume}%` : 'SOUND OFF'}</span>
      </button>

      <button
        type="button"
        className={`global-sound-vol-trigger ${popoverOpen ? 'active' : ''}`}
        onClick={() => setPopoverOpen((v) => !v)}
        aria-expanded={popoverOpen}
        aria-label="Adjust master sound volume"
        title="Master Volume"
      >
        <SlidersHorizontal size={13} aria-hidden="true" />
      </button>

      {popoverOpen && (
        <div className="global-sound-popover" role="dialog" aria-label="Master Sound Volume">
          <div className="global-sound-pop-head">
            <span>Master Volume</span>
            <span className="mono" style={{ color: 'var(--cyan)' }}>{state.volume}%</span>
          </div>
          <input
            type="range"
            min="0"
            max="100"
            step="5"
            value={state.volume}
            onChange={(e) => soundManager.setVolume(e.target.value)}
            className="global-sound-range"
            aria-label="Master sound volume percentage"
          />
          <div className="global-sound-pop-actions">
            <button
              type="button"
              className="global-sound-mini-btn"
              onClick={() => soundManager.setVolume(100)}
            >
              100%
            </button>
            <button
              type="button"
              className="global-sound-mini-btn"
              onClick={() => {
                soundManager.play('click');
              }}
              disabled={!state.enabled || state.volume === 0}
            >
              Test Sound
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
