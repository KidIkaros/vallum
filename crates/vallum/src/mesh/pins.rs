// SPDX-License-Identifier: Apache-2.0

//! Fingerprint pinning (ADR-0069 D7): detection-by-default.
//!
//! Membership truth is server-authoritative, and the worst-case adversary
//! is the server itself at distribution time. The defense proportionate to
//! a personal tailnet is memory: the mesh remembers which key each overlay
//! address has always had, and a change is *loud*.
//!
//! ## Why the anchor is the overlay address, not the line
//!
//! A substitution attack does not introduce a new peer — it retells an
//! *existing* one: "laptop at 10.7.0.4 now has key K′." Pinning keyed by
//! public line would meet the substituted line for the first time and pin
//! it silently, the attack indistinguishable from a new enrolment. The
//! operator's stable reference for a peer is its overlay address — that is
//! what `peer add` assigned and what traffic keys against — so that is the
//! pin's key. Same overlay, different fingerprint: either a re-enrolment
//! the operator performed and knows about, or the attack this file exists
//! to detect. The alarm cannot tell the two apart and does not try —
//! ambiguity is exactly when a human should look.
//!
//! ## Format
//!
//! One JSON object, versioned, legible — this file is evidence, and
//! evidence should be readable at 3 a.m.

use crate::error::Error;
use crate::mesh::fingerprint::Fingerprint;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinFile {
    pub version: u32,
    /// overlay address (as string) → pinned fingerprint hex.
    pub pins: BTreeMap<String, String>,
}

/// What one observation of a distributed peer entry resolved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinVerdict {
    /// First sight of this overlay — fingerprint now pinned. Silent: new
    /// peers enrol, and pinning them is the entire point.
    Pinned,
    /// The pinned fingerprint matches. The common, silent case.
    Steady,
    /// The fingerprint at this overlay CHANGED. Either the operator
    /// re-enrolled the peer and knows it, or distribution is being
    /// substituted — the two are indistinguishable from here, which is the
    /// point of screaming.
    Changed,
}

/// The pinning store.
#[derive(Debug)]
pub struct Pins {
    file: PinFile,
}

impl Pins {
    pub fn load(path: &Path) -> Result<Self, Error> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let file: PinFile = serde_json::from_str(&text).map_err(|error| {
                    Error::Identity(format!(
                        "mesh: pin file {} is corrupt ({error}) — refusing to run unpinned rather \
                         than silently repinning everything",
                        path.display()
                    ))
                })?;
                if file.version != 1 {
                    return Err(Error::Identity(format!(
                        "mesh: pin file {} is version {}, this build speaks 1",
                        path.display(),
                        file.version
                    )));
                }
                Ok(Pins { file })
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Pins {
                file: PinFile {
                    version: 1,
                    pins: BTreeMap::new(),
                },
            }),
            Err(error) => Err(Error::Io(error)),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), Error> {
        let text = serde_json::to_string_pretty(&self.file).map_err(|error| {
            Error::Identity(format!("mesh: pin file cannot serialize: {error}"))
        })?;
        crate::keys::write_private(path, text.as_bytes())
    }

    /// Observe one distributed entry: every overlay it carries is a pin
    /// site. Returns the worst verdict across the entry's overlays and the
    /// list of overlays whose fingerprint changed — the alarm payload.
    /// Multi-overlay peers pin each address independently; a change at any
    /// of them is the change that matters.
    pub fn observe(
        &mut self,
        overlays: &[IpAddr],
        fingerprint: &Fingerprint,
    ) -> (PinVerdict, Vec<IpAddr>) {
        let mut worst = PinVerdict::Steady;
        let mut changed = Vec::new();
        let hex = fingerprint.hex();
        for overlay in overlays {
            let key = overlay.to_string();
            match self.file.pins.get(&key) {
                None => {
                    self.file.pins.insert(key, hex.clone());
                    if worst == PinVerdict::Steady {
                        worst = PinVerdict::Pinned;
                    }
                }
                Some(pinned) if *pinned == hex => {}
                Some(_) => {
                    worst = PinVerdict::Changed;
                    changed.push(*overlay);
                }
            }
        }
        if overlays.is_empty() {
            worst = PinVerdict::Steady;
        }
        (worst, changed)
    }

    /// Operator-initiated repinning after a *known* re-enrolment: drop the
    /// memory of these overlays so the next observation pins fresh. This is
    /// the documented ceremony — the alternative, editing JSON by hand at
    /// 3 a.m., is how pins silently lose meaning.
    pub fn forget(&mut self, overlays: &[IpAddr]) {
        for overlay in overlays {
            self.file.pins.remove(&overlay.to_string());
        }
    }

    pub fn len(&self) -> usize {
        self.file.pins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.file.pins.is_empty()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("mesh-pins-{tag}-{}", std::process::id()))
    }

    fn fp(text: &str) -> Fingerprint {
        Fingerprint::of(text)
    }

    #[test]
    fn first_sight_pins_and_repeat_is_steady() {
        let mut pins = Pins::load(&temp_path("fresh-b")).unwrap();
        let overlays = vec!["10.7.0.4".parse().unwrap()];
        let (verdict, changed) = pins.observe(&overlays, &fp("line-a"));
        assert_eq!(verdict, PinVerdict::Pinned);
        assert!(changed.is_empty());
        let (verdict, changed) = pins.observe(&overlays, &fp("line-a"));
        assert_eq!(verdict, PinVerdict::Steady);
        assert!(changed.is_empty());
    }

    #[test]
    fn a_new_key_at_a_known_overlay_is_the_alarm() {
        let mut pins = Pins::load(&temp_path("fresh-c")).unwrap();
        let overlays: Vec<IpAddr> = vec!["10.7.0.4".parse().unwrap()];
        pins.observe(&overlays, &fp("line-honest"));
        // Substitution: the server now claims 10.7.0.4 has a DIFFERENT key.
        let (verdict, changed) = pins.observe(&overlays, &fp("line-substituted"));
        assert_eq!(verdict, PinVerdict::Changed);
        assert_eq!(
            changed, overlays,
            "the alarm names the overlay under attack"
        );
    }

    #[test]
    fn a_new_overlay_pins_silently_even_when_keys_repeat_elsewhere() {
        let mut pins = Pins::load(&temp_path("fresh-d")).unwrap();
        pins.observe(&["10.7.0.4".parse().unwrap()], &fp("line-a"));
        // A second device enrolling is not an alarm, whatever its key.
        let (verdict, _) = pins.observe(&["10.7.0.9".parse().unwrap()], &fp("line-b"));
        assert_eq!(verdict, PinVerdict::Pinned);
    }

    #[test]
    fn forgetting_releases_a_pin_for_known_reenrolment() {
        let mut pins = Pins::load(&temp_path("fresh-e")).unwrap();
        let overlays: Vec<IpAddr> = vec!["10.7.0.4".parse().unwrap()];
        pins.observe(&overlays, &fp("line-old"));
        pins.forget(&overlays);
        let (verdict, _) = pins.observe(&overlays, &fp("line-new"));
        assert_eq!(
            verdict,
            PinVerdict::Pinned,
            "a forgotten overlay repins — the re-enrolment ceremony, explicit"
        );
    }

    #[test]
    fn pins_survive_a_save_load_round_trip() {
        let path = temp_path("roundtrip-b");
        let mut pins = Pins::load(&path).unwrap();
        pins.observe(&["10.7.0.4".parse().unwrap()], &fp("line-a"));
        pins.save(&path).unwrap();
        let mut reloaded = Pins::load(&path).unwrap();
        let (verdict, _) = reloaded.observe(&["10.7.0.4".parse().unwrap()], &fp("line-a"));
        assert_eq!(verdict, PinVerdict::Steady);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_corrupt_pin_file_refuses_rather_than_repins() {
        let path = temp_path("corrupt-b");
        std::fs::write(&path, "{ not json").unwrap();
        assert!(
            Pins::load(&path).is_err(),
            "a corrupt pin file must never silently reset memory to zero — that is the repinning attack"
        );
        std::fs::remove_file(&path).ok();
    }
}
