# Algorithm 1 – Adaptive Sharing of CTI Data

For every field of a newly reported vulnerability, the publisher decides whether to share the
value as it is or to anonymise it. The decision weighs how **sensitive** the field is for the
publisher against how **necessary** it is for the subscribers, scaled by the vulnerability's
**risk**.

## Notation

| Symbol | Meaning |
|---|---|
| $\sigma$ | Sensitivity Map of the publisher: field $k \mapsto \sigma_k$ |
| $\nu$ | Necessity Map of the subscribers: field $k \mapsto \nu_k$ |
| $\alpha$ | Normalising factor, $\alpha = 10$ (the maximum CVSS score) |
| $I$ | Set of risk-score intervals; interval $i$ covers $(r_{i,\min},\ r_{i,\max}]$ |
| $n$ | A newly reported vulnerability, i.e. a set of field–value pairs $\langle k : v \rangle$ |
| $r_n$ | Risk score of $n$ |
| $d^k_n$ | Decision score of field $k$ of $n$ |
| $\delta^k_n$ | Decision for field $k$: $1$ = keep, $0$ = anonymise |

## Equations

**Risk score** of vulnerability $n$, with CVSS score $s_n$, severity weight $w_n$ and age
$a_n$ in years since publication:

$$
r_n = \frac{s_n \cdot w_n}{\alpha \cdot a_n} \tag{1}
$$

**Decision score** of field $k$:

$$
d^k_n = r_n \cdot \sigma_k + \nu_k \tag{2}
$$

**Decision score range** of interval $i$, over all fields $k$:

$$
d_{i,\min} = \min_k \left( r_{i,\min} \cdot \sigma_k + \nu_k \right), \qquad
d_{i,\max} = \max_k \left( r_{i,\max} \cdot \sigma_k + \nu_k \right) \tag{3}
$$

**Decision** for field $k$, where $r_n \in i$ and $\tau_i$ is the anonymisation threshold
chosen for interval $i$ within $[d_{i,\min},\ d_{i,\max}]$:

$$
\delta^k_n =
\begin{cases}
0 & \text{if } d^k_n \le \tau_i \quad \text{(anonymise)} \\
1 & \text{otherwise} \quad \text{(keep)}
\end{cases} \tag{4}
$$

## Algorithm

> **Require:** Sensitivity Map $\sigma$ of the publisher and Necessity Map $\nu$ of the subscribers.

1. Initialise $\alpha \leftarrow 10$.
2. Calculate the full range of risk scores with Eq. (1), for all possible combinations of values
   in a vulnerability.
3. Divide the risk scores into a set of intervals $I$; each interval $i$ is bounded by
   $r_{i,\min}$ and $r_{i,\max}$.
4. **for each** interval $i \in I$ **do**
   1. Calculate $d_{i,\min}$ and $d_{i,\max}$ with Eq. (3).
   2. $d'_i \leftarrow d_{i,\max} - d_{i,\min}$
5. **for each** newly reported vulnerability $n$ **do**
   1. Calculate $r_n$ with Eq. (1).
   2. **for each** field $\langle k : v \rangle \in n$ **do**
      1. Calculate $d^k_n$ with Eq. (2).
      2. Decide $\delta^k_n$ with Eq. (4).
      3. **if** $\delta^k_n = 1$ **then** keep $v$ in the SDO of $n$
      4. **else** anonymise $v$ in the SDO of $n$

## In this repository

| Algorithm | Implementation |
|---|---|
| $\sigma$, $\nu$, intervals $I$ and thresholds, severity weights $w$ | `policy.yaml` ConfigMap ([example](../../taxii-agent/k8s/policy.example.yaml)) |
| Eq. (1) | `calculate_risk_score` in [decision_making.py](../../taxii-agent/taxii_agent/decision_making.py); $a_n$ is 1 in the publication year and capped at 5 |
| Eq. (2), (4), lines 5.2.1–5.2.4 | `decision_making` / `determine_action` in the same file |
| Anonymise $v$ | keyed HMAC-SHA256 in [anonymization.py](../../taxii-agent/taxii_agent/anonymization.py), so the SDO stays valid STIX 2.1 |
| SDO of $n$ | STIX 2.1 `vulnerability` object; the vulnerability ID is always replaced by `[REDACTED]` |

The implementation sets two thresholds per interval: values up to the first are kept, values up
to the second are anonymised, and anything above is kept.

<details>
<summary>Original LaTeX (algorithmic)</summary>

```latex
\begin{algorithm}[H]
    \caption{Adaptive Sharing of CTI Data}
    \label{alg:decision}
    \begin{algorithmic}[1]
    \REQUIRE $\sigma$ sensitivity map of the publisher and $\nu$ necessity map for a set of subscribers.
    \STATE Initialise $\alpha \leftarrow 10$
    \STATE Calculate the full range of risk scores, using Equation~(\ref{eq:rscore}) for all possible combinations of values in a vulnerability.
    \STATE Divide the risk scores into a set of intervals $I$, each interval $i$ is bound by minimum and maximum scores $ \{r_{i,\min}, r_{i,\max}\}$
    \FOR{$i \in I$}
    \STATE Calculate $d_{i,\min}, d_{i, \max}$ using Equations~(\ref{eq:dmin}) and (\ref{eq:dmax}) respectively.
    \STATE $d'_i \leftarrow d_{i,\max} - d_{i, \min}$
    \ENDFOR
    \FOR{\textbf{each} $n$ newly reported vulnerability}
        \STATE Calculate $r_n$ by Equation~(\ref{eq:rscore})
        \FOR{$\langle k:v \rangle \in n$}
            \STATE Calculate $d^k_n$ using Equation~(\ref{eq:dscore})
            \STATE Decide $\delta^k_n$ using Equation~(\ref{eq:algo})
            \IF{$\delta^k_n = 1$}
                \STATE keep $v$ in the SDO of $n$
            \ELSE
                \STATE Anonymise $v$ in the SDO of $n$
            \ENDIF
        \ENDFOR
    \ENDFOR
    \end{algorithmic}
\end{algorithm}
```

</details>
