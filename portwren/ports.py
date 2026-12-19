"""Turn text like "22,80,8000-8100" into a sorted list of port numbers."""


def parse_ports(text):
    if text.strip().lower() == "all":
        return list(range(1, 65536))

    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue

        if "-" in part:
            low, _, high = part.partition("-")
            first, last = _to_port(low), _to_port(high)
            if first > last:
                raise ValueError(f"range runs backwards: {part!r}")
            ports.update(range(first, last + 1))
        else:
            ports.add(_to_port(part))

    if not ports:
        raise ValueError("no ports given")
    return sorted(ports)


def _to_port(text):
    try:
        number = int(text)
    except ValueError:
        raise ValueError(f"not a port number: {text!r}") from None
    if not 1 <= number <= 65535:
        raise ValueError(f"port out of range (1-65535): {number}")
    return number
