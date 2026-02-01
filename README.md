# Patron PAM Module

This project is a PAM module which integrates with Patron C2

## Creating the payloads
- Run `python3 build.py`
- This will generate files:
    - `./target/debug/linux/pam/pam_patron.so`
    - `./target/debug/linux/pam/mod_precompiled.h`
    - `./target/debug/linux/installer/pam-installer`
    - `./target/release/linux/pam/pam_patron.so`
    - `./target/release/linux/pam/mod_precompiled.h`
    - `./target/release/linux/installer/pam-installer`

## Deploying
- Deploy a Patron socket listener payload to the victim
- Place the `./target/release/linux/installer/pam-installer` on the victim machine
- Run the `pam-installer` and remove the installer binary.
- PAM auth entries will show under the "Keylogs" tab per-agent.
