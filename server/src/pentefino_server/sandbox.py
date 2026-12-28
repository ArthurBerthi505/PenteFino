"""Roda a CLI com limites de recursos, em um processo separado do worker.

Os limites valem em Linux (o container). No Windows só o tempo é limitado, por quem chama.
"""

import sys

CPU_SECONDS = 600
MEMORY_BYTES = 2 * 1024**3
FILE_BYTES = 100 * 1024**2
OPEN_FILES = 512


def limit_resources() -> None:
    if sys.platform != "win32":
        import resource

        for name, value in (
            (resource.RLIMIT_CPU, CPU_SECONDS),
            (resource.RLIMIT_AS, MEMORY_BYTES),
            (resource.RLIMIT_FSIZE, FILE_BYTES),
            (resource.RLIMIT_NOFILE, OPEN_FILES),
            (resource.RLIMIT_CORE, 0),
        ):
            _, hard = resource.getrlimit(name)
            if hard != resource.RLIM_INFINITY:
                value = min(value, hard)
            resource.setrlimit(name, (value, value))


def main() -> None:
    limit_resources()
    from pentefino.cli import app

    app(args=sys.argv[1:], prog_name="pentefino")


if __name__ == "__main__":
    main()
