"""Public constructor."""

from labkit.game import GmwGame


def create_game(exercise="semi-honest", random_bytes=None):
    """Create one fresh game: you are Bob, and you may lie."""
    return GmwGame(exercise) if random_bytes is None else GmwGame(exercise, random_bytes)


__all__ = ["create_game"]
