sensitivity_map = {
    "fixedVersion": 1,
    "installedVersion": 3,
    "lastModifiedDate": 1,
    "links": 2,
    "primaryLink": 2,
    "publishedDate": 2,
    "resource": 1,
    "score": 2,
    "severity": 3,
    "target": 1,
    "title": 3,
}

necessity_map = {
    "fixedVersion": 1,
    "installedVersion": 3,
    "lastModifiedDate": 2,
    "links": 1,
    "primaryLink": 2,
    "publishedDate": 3,
    "resource": 3,
    "score": 2,
    "severity": 3,
    "target": 1,
    "title": 3,
}

decision_thresholds = [
    {"range": (2.4, float('inf')), "include": 8, "anonymize": 12},
    {"range": (1.5, 2.4), "include": 7, "anonymize": 11},
    {"range": (0.7, 1.5), "include": 5, "anonymize": 8},
    {"range": (0.3, 0.7), "include": 4, "anonymize": 6},
    {"range": (0.01, 0.3), "include": 3, "anonymize": 4},
]