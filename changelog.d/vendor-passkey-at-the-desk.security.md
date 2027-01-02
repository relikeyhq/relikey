- A vendor's person registers their ReliKey passkey at the desk before they are linked to their company's provider;
  `realm.py vendor-link` refuses a person without one, and a linked person without a passkey is denied at the vendor
  sign-in with what to do. A sign-in through the vendor no longer leads to a passkey registration.
- `realm.py passkey-reset <username>` for a lost passkey: removes it, ends the person's broker sessions and asks for a
  new one at their next desk sign-in.
