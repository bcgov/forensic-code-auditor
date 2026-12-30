import os


def unpack(entries, destination):
    written = []
    for name, data in entries:
        target = os.path.join(destination, name)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as handle:
            handle.write(data)
        written.append(target)
    return written


def total_bytes(entries):
    return sum(len(data) for _, data in entries)
