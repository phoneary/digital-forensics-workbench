# System Architecture

```text
                    +-----------------------------+
                    |       Tkinter GUI            |
                    | Evidence / Disk / Carving    |
                    | JPEG / Copy-Move / Hash      |
                    | Report export                |
                    +--------------+--------------+
                                   |
             +---------------------+----------------------+
             |                     |                      |
             v                     v                      v
    +----------------+   +------------------+   +--------------------+
    | hashing.py     |   | disk_image.py    |   | carving.py         |
    | MD5/SHA hashes |   | MBR / GPT        |   | JPG / PNG / PDF     |
    | evidence JSON  |   | FAT32 / NTFS BPB |   | signature carving  |
    +----------------+   +------------------+   +--------------------+
             |                     |                      |
             +---------------------+----------------------+
                                   |
                    +--------------+--------------+
                    |                             |
                    v                             v
          +--------------------+       +----------------------+
          | jpeg_forensics.py  |       | image_forgery.py     |
          | JPEG marker parser |       | block-match heuristic|
          +--------------------+       +----------------------+
                                   |
                                   v
                         +--------------------+
                         | reporting.py       |
                         | PDF / JSON / HTML  |
                         +--------------------+
```

## Data flow

1. The user selects a file or raw image file through the GUI.
2. The selected source is opened for reading; no write operation is performed on the source.
3. Analysis modules return structured Python dictionaries.
4. The GUI displays the results and stores them in the current session.
5. The reporting module exports the current session to PDF, JSON, or HTML.

## Design principles

- Separate analysis logic from the graphical interface.
- Prefer transparent, explainable checks over claims of automated certainty.
- Preserve source evidence and write outputs to separate paths.
- Record limitations alongside findings.
