from typing import Sequence, Set

from backend.compiler import LOGSOURCES
from backend.models import LogEntry, SimulationMetrics
from backend.simulator import metrics_for_predictions


def replay_sigma(sigma_yaml: str, logs: Sequence[LogEntry]) -> SimulationMetrics:
    try:
        from sigma.collection import SigmaCollection
        from sigma.correlations import SigmaCorrelationRule
        from sigma.matching import Event, EventLogSource, SigmaMatcher
    except ImportError as error:
        raise RuntimeError(
            "Sigma replay requires Python 3.11+ and evaluation/requirements.txt."
        ) from error

    collection = SigmaCollection.from_yaml(sigma_yaml)
    has_correlation = any(isinstance(rule, SigmaCorrelationRule) for rule in collection.rules)
    matcher = SigmaMatcher(collection, max_events_per_match=None)
    events = []
    indices = {}
    for index, log in enumerate(logs):
        if log.event_type not in LOGSOURCES:
            raise ValueError("Unsupported log event type: {}".format(log.event_type))
        event = Event(
            timestamp=log.timestamp,
            logsource=EventLogSource(**LOGSOURCES[log.event_type]),
            data=log.fields,
        )
        events.append(event)
        indices[id(event)] = index

    predicted: Set[int] = set()
    for event in sorted(events, key=lambda item: item.timestamp):
        for match in matcher.match(event):
            if has_correlation != isinstance(match.rule, SigmaCorrelationRule):
                continue
            for matched_event in match.events:
                predicted.add(indices[id(matched_event)])
    return metrics_for_predictions(logs, predicted)
