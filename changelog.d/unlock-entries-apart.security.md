- Phoned unlock: self-service challenges have their own hourly cap and never replace a challenge the admin made, so
  self-service can no longer use up or cancel the admin's path; `-entry` may be given only once.
- Phoned unlock: a challenge counts toward the hourly cap only once its presence proof is verified. Until then it
  lapses after 5 minutes, and at most two wait per entry, so challenges nobody proved can no longer fill the cap.
