# Ansible Galaxy breach, December 2026

| Field             | Value                                                                                      |
|-------------------|--------------------------------------------------------------------------------------------|
| Source            | [StepSecurity, 2026-12-28][stepsecurity]; [official notice][forum]; [Lava Security][lava]  |
| Report written    | 2026-12-29 (see [Change log](#change-log))                                                 |
| CVE               | None found                                                                                 |
| Affected          | The registry galaxy.ansible.com, reported from 2026-12-07 until it went offline 2026-12-26 |
| Collections       | None known to be modified, but this is not ruled out                                       |
| Impact            | Stolen Galaxy credentials; possible tampering with collections and roles                   |
| My systems        | Not affected, see [My systems](#my-systems)                                                |

## Summary

An attacker ran code on the servers behind Ansible Galaxy, the public registry for
Ansible collections and roles. The Ansible community confirms a security incident.
It has not confirmed the date, the cause or what was taken. Those details come from
two security companies, Lava Security and StepSecurity.

**Nobody has shown that a collection was changed.** StepSecurity looked at all 1,026
collection versions published from 7 to 26 December and found no malicious change, but
says that this is not an all-clear. Galaxy is offline, and there is no date for its return.

## What to do

Anything downloaded from Galaxy since 2026-12-07 09:11 UTC is in scope. That includes
old, pinned versions that were downloaded again: a published release on Galaxy
[can be replaced][mutable], so a pinned version number is not enough.

1. **Do not delete or reinstall anything yet.** The installed files, caches and saved
    archives are what there is to compare.
2. **Find what was downloaded, and when.** An install from a server leaves a
    `.info` directory next to the collection, and a role gets
    `meta/.galaxy_install_info`:

    ```sh
    ansible-config dump | grep -E 'COLLECTIONS_PATHS|DEFAULT_ROLES_PATH'
    find ~/.ansible /usr/share/ansible /etc/ansible -newermt '2026-12-07 09:11 UTC' \
      \( -name GALAXY.yml -o -name MANIFEST.json -o -name .galaxy_install_info \)
    ```

    This misses CI jobs, containers and anything that was overwritten later.
3. **Compare it with another source**: the release tag in the collection's git
    repository, or the [alai mirror][alai]. The mirror copies from Galaxy, so for
    versions published in the window only git is independent.
    `ansible-galaxy collection verify --offline` is not enough. It checks the files
    against the manifest that came with them.
4. **If something differs and cannot be explained**, treat the control node and the
    managed hosts as compromised. Rotate everything that Ansible could read: SSH
    keys, vault passwords and cloud credentials.
5. **If you have logged in to Galaxy with GitHub**, revoke the "Ansible Galaxy" OAuth
    app in the GitHub settings. If you publish, rotate the Galaxy API token.
6. **If you run galaxy_ng or a private Automation Hub**, StepSecurity recommends
    `run_ansible_doc = False` in `/etc/galaxy-importer/galaxy-importer.cfg`, and
    a review of what was imported since 7 December.

Until Galaxy is back, collections can be installed from git, pinned to a commit.

## Timeline

Times are in UTC.

| Date             | Event                                                                       | Source                       |
|------------------|-----------------------------------------------------------------------------|------------------------------|
| 2026-12-01 21:51 | Last releases of the `ansible` package, 15.1.0 and 14.7.0                   | [PyPI][pypi]                 |
| 2026-12-07 09:11 | The first of 14 malicious uploads; the last is at 09:22                     | [StepSecurity][stepsecurity] |
| 2026-12-26       | Lava finds the breach and reports it to Red Hat                             | [Lava][lava]                 |
| 2026-12-26 12:49 | Last update of the mirror that StepSecurity used                            | [StepSecurity][stepsecurity] |
| 2026-12-26 16:25 | Galaxy is announced as down, first described as maintenance                 | [Forum][forum], [StepSecurity][stepsecurity] |
| 2026-12-27 19:24 | `run_ansible_doc = False` is set in Galaxy's configuration                  | [Commit][commit], time from [StepSecurity][stepsecurity] |
| 2026-12-28 14:20 | The notice now confirms a security incident                                 | [Forum][forum]               |
| 2026-12-28 14:33 | Ansible 15.2.0 and community.general 14.2.0 have to wait for Galaxy         | [Forum][forum]               |

## How it works

This is StepSecurity's analysis. Red Hat has not published a root cause, and Lava is
withholding details of what it calls a zero-day.

1. Galaxy ran `ansible-doc` on every uploaded collection to build its documentation.
2. `ansible-doc` imports some of the collection's Python files, such as doc fragments.
    Code at the top level of those files then runs on Galaxy's import worker.
3. The attacker uploaded collections with such code. It collected environment
    variables, cloud credentials, Kubernetes secrets and data from Galaxy's database,
    including GitHub OAuth tokens and the admin password hash.
4. It then failed on purpose, so that the result showed up in the import log that
    the uploader can read. There was no command-and-control server.

The code ran on Galaxy's servers, not on the machines of people who installed
collections. The risk for users is what the attacker could do with the stolen
credentials, such as replacing an archive.

## Is it known what was affected?

| Item                                 | Status                                                                         |
|--------------------------------------|--------------------------------------------------------------------------------|
| Versions published 7 to 26 December  | No malicious change found in 1,026 versions; 374 of them match git             |
| `os_migrate.vmware_migration_kit` 2.4.0 | Unresolved: has binaries that could not be traced to source. So does the version before |
| `artis3n.tailscale` 1.2.1            | Unresolved: the archive was replaced and the replacement was not recovered     |
| Other replaced archives              | 9 were not recovered                                                           |
| Roles                                | Unknown. Galaxy only points to a GitHub repository, and there is no copy of those pointers from after 7 December |
| Versions changed after the mirror's last update | Unknown                                                             |
| `ansible` on PyPI                    | Not affected according to StepSecurity: the last releases are from before the attack |
| `ansible-core`                       | Not built from Galaxy, according to StepSecurity                               |
| Red Hat Automation Hub               | Not stated                                                                     |

## Indicators

There are no network indicators. The files below are the attacker's own uploads, and
should not exist anywhere. The namespace has not been published.

| Collection    | Version | SHA-256 of the archive                                             |
|---------------|---------|--------------------------------------------------------------------|
| `exfilpoc`    | 1.0.1   | `1b8b86bf4e53c3b1d1a9b904c3d6b6ef7b318d618984a47a420a26e735ff21bc` |
| `exfilpoc`    | 1.0.3   | `4be42d355faf44b0677a53a38423d7e5be706bd168a3b937232b31b4268ad089` |
| `exfilpoc`    | 1.0.4   | `60073b37caba938f446c86360e5508f7468398d176161d13bf9d0724b5b947d9` |
| `exfilpoc`    | 1.0.5   | `b9494b3aa1db0febfb7497cac9b8510b0e7a37ac38097f005844dfb22040b2d9` |
| `exfilpoc`    | 1.0.6   | `b26a9a52c397b8ab27f008b3cf392d5bf3515b91a09a3f30b4ce5dd18108bb08` |
| `exfilpoc`    | 1.0.7   | `a8ca8eaab567d385d2be33e32cf7c550746c781ab5418d3593f14db3722ebdec` |
| `exfilpoc`    | 1.0.8   | `db10ff9bd1461c69add7b1bfa7f16630b36dd91b7b79ce61d946cb009582fdd7` |
| `exfilpoc`    | 1.0.9   | `3dab1e1c08024a634568f49cccaa8d5ab9926fea65ea8d4f71b48ffd1bb18913` |
| `exfilprobe`  | 1.0.1   | `823640903810e9759a8ed13321673dc1e79e696b5727c46396d7576ecc1775a4` |
| `exfilprobe2` | 1.0.1   | `968d4a2a8fe1d97d58830554d55df6025d4900302d4aa528ecfad0cddaa69882` |
| `exfilprobe2` | 1.0.2   | `3c746a9c64448658e0f733227eb5bce78c9df12fc5a042e8f30292898fccaf1b` |
| `exfilprobe3` | 1.0.1   | `ea22f0d1d6ab804d7403dee715ad5ae9c268e52d08de3c3b8b1a802e6e5cd564` |
| `exfilprobe4` | 1.0.1   | `83c0cbe0f563cebd90466b0c6c27baf1787453ff616a1ceb335cb6de0fa6035b` |
| `exfilprobe5` | 1.0.1   | `b26894bb9d67baee7a13b95b5f5b93085a7032fa8e0be57b4a37458556db2a41` |

Other strings: the file name `pwnfrag.py`, a module named `pwn`, and
`pwnfrag-db9-done` in import logs.

## My systems

Checked on 2026-12-29: **not affected.** One machine downloads collections from
Galaxy, and it last did so before 2026-12-07 09:11 UTC.

| System                       | Uses Galaxy                                   | Result       | Basis                                                                 |
|------------------------------|-----------------------------------------------|--------------|-----------------------------------------------------------------------|
| Ansible control node         | Yes: installs the pinned collections from Galaxy | Not affected | Last download 2026-12-03; nothing changed since, see [Control node](#control-node) |
| Laptop                       | No: Homebrew `ansible` 15.1.0, collections included | Not affected | Built from the PyPI release of 2026-12-01; matches it, see [Laptop](#laptop) |
| CI                           | Could have: ansible-lint installs collections | Not affected | ansible-lint was inactive in every run since 2026-12-07               |
| Renovate                     | Yes: version lookups only                     | Not affected | Reads metadata, downloads no archives; no collection updates since 2026-12-01 |
| Servers                      | No                                            | Not affected | No `ansible-galaxy` and no files installed from Galaxy                |
| Other repositories           | No                                            | Not affected | No requirements files, Galaxy commands, ansible-lint hooks or `galaxy.yml` |
| Galaxy account               | No                                            | Not affected | No "Ansible Galaxy" OAuth app in GitHub; I publish nothing, so no API token |

No roles are installed from Galaxy anywhere.

### Control node

My Ansible configuration pins two collections, `ansible.posix` 2.2.2 and
`community.general` 14.1.0, and the control node installs them with
`ansible-galaxy collection install -r requirements.yml`. The pins last changed
on 2026-12-01.

| Collection                                 | Downloaded from Galaxy |
|--------------------------------------------|------------------------|
| `ansible.posix` 2.2.2                      | 2026-11-16 15:02 UTC   |
| `community.library_inventory_filtering_v1` 1.1.5 (dependency) | 2026-11-16 15:03 UTC |
| `community.general` 14.1.0                 | 2026-12-03 07:43 UTC   |

The times come from the `.info` directories that `ansible-galaxy` writes. None of
the 3,636 files under the collection path has a modification or change time after
2026-12-07 09:11 UTC, and Galaxy's local API cache was last written on
2026-12-03. So nothing was downloaded again during the window.

### Laptop

Homebrew's `ansible` 15.1.0 bundles its collections, among them the two above in
the same versions. It was installed from a bottle on 2026-12-15, during the
window, but the formula builds it from the PyPI source archive. Its SHA-256
(`17d608b6…902fbf`) is the one PyPI lists for the upload of 2026-12-01 21:50 UTC.
I diffed the installed `ansible_collections` against that archive: no file was
changed or added; the only differences are tests, docs and dotfiles that Homebrew
leaves out. There is nothing in `~/.ansible/collections` or the roles paths.

### Next update

The next update of a pinned collection will be downloaded from Galaxy, whose
archives are not yet known to be intact. Before installing it, I will compare it
with the release tag in the collection's git repository.

Follow-up is in [issue #17](https://github.com/reuteras/security-reports/issues/17).
It stays open, though no system is affected, to bring in new information such as
the root cause, the attacker and the motivation.

## What I verified

- Read the StepSecurity article, the forum thread, Lava's post and the Galaxy commit
  on 2026-12-29.
- The time of the first forum post, from the forum's own data.
- The release dates of `ansible` and `ansible-core` on PyPI. The latest ansible-core
  releases are from 2026-11-30.
- None of the attacker's collection names are in the mirror's list on 2026-12-29.
- My systems, on 2026-12-29: install times and file times of the collections,
  CI logs since 2026-12-07, the Homebrew formula's source hash against PyPI, and a
  diff of the installed collections against the PyPI archive.

I have not seen the malicious uploads, and have not repeated StepSecurity's comparison.
The hashes are copied from the article. The commit does not mention the incident; the
connection is StepSecurity's.

## Change log

### 2026-12-29

- Tracking issue #17 added.
- My systems checked: not affected.
- First version.

## References

- [StepSecurity: what we verified, and how to check your exposure][stepsecurity]
- [Ansible forum: official notice and discussion][forum]
- [Lava Security: the researchers who reported the breach][lava]
- [galaxy_ng commit 8dc9a6b][commit]
- [alai, the mirror][alai]

[stepsecurity]: https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure
[forum]: https://forum.ansible.com/t/galaxy-ansible-com-currently-down/47041
[mutable]: https://forum.ansible.com/t/galaxy-ansible-com-currently-down/47041?page=3
[lava]: https://lava.security/blog/ansible-galaxy-compromise
[commit]: https://github.com/ansible/galaxy_ng/commit/8dc9a6bbf5febf8fc697b0b33d579ae2dc91f655
[pypi]: https://pypi.org/project/ansible/#history
[alai]: https://docs.alai.sh/
