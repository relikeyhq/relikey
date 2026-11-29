- The agent refuses a bundle whose `dropped` member (edge protocol 1.6: what the signer left out and why) is
  malformed, null included, as KeyClerk's reference verifier does: at most 100 entries of {lease_id, why}, each
  reason 1 to 4 texts of at most 200 characters. The vectors come from KeyClerk's signed v0.29.0 tag.
