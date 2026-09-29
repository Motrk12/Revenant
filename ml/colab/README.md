# Training on Google Colab

[`train_revenant_colab.ipynb`](train_revenant_colab.ipynb) trains the three Project Revenant models on
the **real** datasets using a free Colab CPU runtime, then downloads the trained ONNX models and the
evaluation metrics back to you. Use it when your own machine is short on disk, RAM or bandwidth for the
full datasets (EMBER2024 alone is ~46 GB unpacked).

## How to run it

1. Open <https://colab.research.google.com/> ▸ *File ▸ Upload notebook* ▸ pick
   `train_revenant_colab.ipynb`.
2. *Runtime ▸ Change runtime type ▸* **CPU** (no GPU needed).
3. **Step 1** asks you to upload your code: on your PC, zip the `ml/` folder into `ml.zip` and upload
   it when prompted. (Or push the repo to GitHub and use the `git clone` line instead.)
4. Run the cells top to bottom. Each dataset has its own section and is independent — run only the ones
   you want:
   - **network** (CIC-IDS2017) — fast, start here.
   - **behaviour** (RanSAP) — needs a Kaggle API token (`kaggle.json`); the notebook explains where to
     get it.
   - **static** (EMBER2024) — largest; `SAMPLE_RATE` trades training data for RAM/time.
5. **Step 4** evaluates and prints the headline metrics; **Step 5** downloads
   `revenant_models.zip`.

## After it finishes

Unzip `revenant_models.zip` into your `ml/` folder so you get `ml/artifacts/<kind>/model.onnx` and
`ml/reports/metrics.json`. Those paths are what the backend inference host and the report expect.
`ml/artifacts/` and `ml/reports/` are gitignored (models and generated metrics are not committed), so
keep the zip as your copy of the trained models.

The notebook installs current library versions from PyPI rather than the exact pins in
`ml/pyproject.toml`, so it keeps working whatever Python version Colab ships. The training and
evaluation code it runs is exactly your committed `ml` package.
