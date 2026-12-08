# Intrusion Detection on NF-ToN-IoT-v3 with Modified Binary Grey Wolf Optimisation (MBGWO) and Random Forest

![Python](https://img.shields.io/badge/Python-3.x-blue) ![scikit-learn](https://img.shields.io/badge/scikit--learn-Random%20Forest-orange) ![Status](https://img.shields.io/badge/type-course%20project-lightgrey)

A network intrusion detection pipeline for IoT traffic. A **Modified Binary Grey Wolf Optimiser (MBGWO)** selects a compact set of NetFlow features and a **Random Forest** classifies each flow as *Benign* or one of 9 attack types. Built for a Cyber Security course (complex computing problem).

## Highlights

- Data: **2 % random sample** of NF-ToN-IoT-v3 (27.5 M flows) → 445,849 flows after cleaning, 49 candidate features, 10 classes.
- **Leakage-free evaluation:** identifiers and the binary label removed, duplicates removed *before* the split, optimiser scored on a validation split, test set used once at the end.
- **MBGWO** = binary GWO + two modifications (diversified initialisation, decaying bit-flip mutation).
- MBGWO kept **7 of 49 features (−86 %)** with test accuracy **92.63 %** (92.80 % with all features) and **~74 % shorter** training time.
- Honest trade-off: recall on the **scanning** class fell (27.4 % → 7.6 %). See [Findings](#findings).

## Dataset

[NF-ToN-IoT-v3](https://espace.library.uq.edu.au/view/UQ:44d7c5e) (NetFlow version of ToN-IoT, University of Queensland): 27,520,260 flows, 53 NetFlow features plus a binary `Label` and a multi-class `Attack` column.

> The dataset is **not included** in this repository (the zip is about 5.3 GB). Download it from the link above (check the dataset page for its terms of use).

| Class | Flows after cleaning | Share |
| --- | ---: | ---: |
| Benign | 265,789 | 59.61 % |
| xss | 56,530 | 12.68 % |
| ddos | 54,558 | 12.24 % |
| password | 31,864 | 7.15 % |
| scanning | 21,355 | 4.79 % |
| injection | 7,605 | 1.71 % |
| dos | 4,043 | 0.91 % |
| Backdoor | 3,911 | 0.88 % |
| mitm | 111 | 0.02 % |
| ransomware | 83 | 0.02 % |

**Preprocessing:** dropped source/destination IPs and flow timestamps (identify hosts/sessions, not attack behaviour), dropped the binary `Label` (it leaks the target), removed 104,286 duplicate flows (≈19 %) before splitting. No scaling or encoding is needed: all 49 remaining features are numeric and Random Forest is scale-invariant.

**Split (stratified, seed 42):** 80 % train (356,679) / 20 % test (89,170). Inside train, 20 % is a validation set used only for the optimiser's fitness.

## Pipeline

![Pipeline](images/pipeline.png)

## Method

**Random Forest** (scikit-learn): 10 trees inside the optimiser (fast), 100 trees for the final models, same settings and seed for all feature sets.

**Binary GWO (baseline).** Each wolf is a 0/1 vector over the 49 features. The three best wolves (alpha, beta, delta) lead; every wolf builds one binary candidate towards each leader using a sigmoid step, the three candidates are merged by crossover, and a new wolf is kept only if its fitness improves.

**MBGWO (this project).** Two changes to the baseline; everything else is identical so the comparison is fair:

| | Modification | Why |
| --- | --- | --- |
| M1 | **Diversified initialisation**: each wolf starts with its own random density (20–80 % of features on) | the first population already covers small and large subsets |
| M2 | **Adaptive bit-flip mutation**: after crossover each bit flips with probability `0.05 · (1 − t/T)` | re-injects new feature combinations early, fades to zero at the end |

**Fitness (maximised):** `0.9 · validation_accuracy + 0.1 · (1 − selected_features / 49)`

![MBGWO flowchart](images/mbgwo_flowchart.png)

Settings: 8 wolves, 10 iterations, 3 independent runs per optimiser (seeds 42–44).

## Results

Test set (89,170 flows), Random Forest with 100 trees:

| | All 49 features | bGWO (21) | MBGWO (7) |
| --- | ---: | ---: | ---: |
| Accuracy | 92.80 % | **93.35 %** | 92.63 % |
| Precision (macro) | 87.35 % | **89.08 %** | 85.91 % |
| Recall (macro) | **78.99 %** | 76.83 % | 74.02 % |
| F1 (macro) | **82.27 %** | 80.94 % | 77.29 % |
| False-positive rate (attack vs benign) | 4.00 % | 2.89 % | **2.57 %** |
| Detection rate (attack vs benign) | **89.34 %** | 88.98 % | 86.78 % |
| Features used | 49 | 21 | **7** |
| Training time (Google Colab) | 110.5 s | 49.0 s | **28.4 s** |

Optimiser level (3 runs each): best fitness **0.9168 (MBGWO)** vs 0.8930 (bGWO); average number of selected features 10.0 vs 18.7 at almost equal validation accuracy (92.12 % vs 92.20 %).

MBGWO-selected features: `IN_BYTES`, `IN_PKTS`, `OUT_BYTES`, `CLIENT_TCP_FLAGS`, `DURATION_OUT`, `TCP_WIN_MAX_OUT`, `DNS_QUERY_TYPE`.

![Convergence](images/convergence.png)
![Metrics](images/metrics.png)
![Confusion matrices](images/confusion_matrices.png)

### Findings

- MBGWO found much smaller subsets at the same validation accuracy and gave a higher fitness in all three runs, but this is a trend from only 3 runs, not a significance test.
- On the test set MBGWO is **not better on every metric**: plain bGWO (21 features) gave the best accuracy, and macro recall is lowest for MBGWO.
- **Why scanning dropped:** with all features, 72.5 % of scanning flows are already called Benign; with the 7 MBGWO features it is 92.1 %. The features that best separate scanning from Benign in a separate check (`L4_SRC_PORT`, `L4_DST_PORT`, `L7_PROTO`) were not selected. The fitness only sees overall accuracy and scanning is ~4.8 % of the flows, so the optimiser barely noticed the loss (scanning lost 842 correct flows, Benign gained 760). The check is in [`scripts/scanning_analysis.py`](scripts/scanning_analysis.py). Feature importance shows association, not proof of cause.

## Repository structure

```
.
├── IDS_NFToN_MBGWO_RF.ipynb      # full pipeline (sampling → cleaning → bGWO/MBGWO → Random Forest → plots)
├── scripts/scanning_analysis.py  # extra analysis of the scanning-class drop
├── images/                       # figures used in this README
├── requirements.txt
└── README.md
```

## How to run

### Google Colab
1. Download the dataset zip from the [UQ page](https://espace.library.uq.edu.au/view/UQ:44d7c5e) and upload it to your Google Drive (any folder under *My Drive*).
2. Upload `IDS_NFToN_MBGWO_RF.ipynb` to Colab and choose **Runtime → Run all**. Allow Drive access when asked.
3. The first cell mounts Drive, finds the zip, and the sampling cell creates the 2 % sample (`NF-ToN-IoT-v3_2pct.csv`) in `My Drive/Colab Notebooks/`. Later runs reuse it.

### Local
```bash
pip install -r requirements.txt
# put NF-ToN-IoT-v3.csv (unzipped) in the same folder as the notebook
jupyter notebook IDS_NFToN_MBGWO_RF.ipynb
```
Expected run time is roughly 20–30 minutes depending on the machine (most of it is the optimiser).

### Reproducibility
The sample, the splits and the optimiser runs use fixed seeds (42; runs use 42, 43, 44), so results should repeat. Small differences are possible across hardware and library versions, and training times depend on the machine.

## Limitations

- Only a 2 % sample was used; the split is random (not time-ordered), so flows of one attack session can appear in both train and test and results may be optimistic.
- Lab-generated dataset; source/destination ports may behave differently on real networks.
- The optimiser scores subsets with a small proxy forest (10 trees, 50,000 flows).
- 3 runs per optimiser, no statistical test, no tuning of mutation rate or fitness weights; M1 and M2 were not evaluated separately.
- Fitness ignores class balance, so rare classes (scanning, mitm, ransomware) can be sacrificed. mitm and ransomware have only 22 and 16 test flows, so their numbers are unstable.
- One dataset and one classifier (no SVM or deep learning comparison).

## Future work

Class-aware or multi-objective fitness (macro-F1, false-negative rate and subset size together), class weights, ablation of M1 and M2, more runs with statistical tests, a time-ordered split, the larger 5 % sample, and comparison with PSO, genetic algorithms and other classifiers.

## Team

Ayesha Ismail and Ummelaila (Cyber Security course project, BS Information Technology).

## References

- Mirjalili, S., Mirjalili, S. M., & Lewis, A. (2014). Grey wolf optimizer. *Advances in Engineering Software, 69*, 46–61.
- Emary, E., Zawbaa, H. M., & Hassanien, A. E. (2016). Binary grey wolf optimization approaches for feature selection. *Neurocomputing, 172*, 371–381.
- Breiman, L. (2001). Random forests. *Machine Learning, 45*(1), 5–32.
- Moustafa, N. (2021). A new distributed architecture for evaluating AI-based security systems at the edge: Network TON_IoT datasets. *Sustainable Cities and Society, 72*, 102994.
- Sarhan, M., Layeghy, S., & Portmann, M. (2022). Towards a standard feature set for network intrusion detection system datasets. *Mobile Networks and Applications, 27*(1), 357–370.

## Acknowledgements

Dataset: NF-ToN-IoT-v3, University of Queensland. AI assistance: Claude (Anthropic) was used for code drafting, explanations and documentation; the results above come from our own runs of the notebook.
