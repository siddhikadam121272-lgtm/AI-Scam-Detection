
import os
import re
import __main__
import joblib
import pandas as pd
import streamlit as st
import matplotlib.pyplot as plt

from datetime import datetime
from urllib.parse import urlparse
from url_model_utils import make_host_column, classify_url


# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="Sentinel | AI Scam Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

__main__.make_host_column = make_host_column


# ==================================================
# LOAD MODEL AND EVALUATION
# ==================================================

@st.cache_resource
def load_model():
    return joblib.load("url_text_model_v2.pkl")


@st.cache_data
def load_evaluation():
    if os.path.exists("v2_evaluation.pkl"):
        return joblib.load("v2_evaluation.pkl")
    return None


# ==================================================
# SENTINEL THEME
# ==================================================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: Inter, 'Segoe UI', Arial, sans-serif;
}

.stApp {
    background: #f1f5fb;
    color: #0b2347;
}

.block-container {
    padding-top: 1.5rem;
    padding-bottom: 2rem;
    max-width: 1500px;
}

[data-testid="stSidebar"] {
    background: linear-gradient(165deg, #071827, #061221 80%);
}

[data-testid="stSidebar"] * {
    color: #eaf5ff;
}

.brand {
    display: flex;
    align-items: center;
    gap: 12px;
    margin: 8px 0 10px;
}

.brand-icon {
    font-size: 43px;
}

.brand-name {
    font-size: 29px;
    font-weight: 800;
    line-height: 1.05;
}

.brand-name small {
    display: block;
    color: #32d6f1;
    font-size: 14px;
    margin-top: 5px;
}

.tagline {
    color: #d7e8f8;
    font-size: 14px;
    line-height: 1.6;
    margin-bottom: 25px;
}

.hero {
    background: radial-gradient(ellipse at 75% 40%,
        #075083 0, #092b4a 30%, #061626 75%);
    border: 1px solid #173c5e;
    border-radius: 14px;
    color: white;
    padding: 32px;
    margin-bottom: 22px;
}

.hero h1 {
    font-size: clamp(28px, 3vw, 42px);
    color: white;
    font-weight: 800;
    line-height: 1.2;
    margin-bottom: 12px;
}

.hero h1 span {
    color: #32d6f1;
}

.hero p {
    font-size: 15px;
    color: #e0efff;
    line-height: 1.8;
}

.panel {
    background: white;
    border: 1px solid #d7e4f5;
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 16px;
    box-shadow: 0 3px 12px #dce7f220;
}

.panel h3 {
    color: #0b2347;
}

.subtle {
    color: #526b91;
    font-size: 13px;
    line-height: 1.7;
}

.feature {
    background: white;
    border: 1px solid #d7e4f5;
    border-radius: 12px;
    padding: 20px;
    min-height: 145px;
}

.feature h3 {
    color: #0b2347;
    font-size: 17px;
}

.feature p {
    color: #526d99;
    font-size: 13px;
    line-height: 1.6;
}

.safe-card {
    background: linear-gradient(145deg, #f0fcf8, #ddf6f0);
    border: 1px solid #9de5d5;
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 16px;
}

.danger-card {
    background: linear-gradient(145deg, #fff7f7, #fff0f0);
    border: 1px solid #ffb4b4;
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 16px;
}

.quote {
    background: radial-gradient(circle at 80% 50%,
        #124e80, #061629 75%);
    border-radius: 12px;
    color: white;
    padding: 20px;
    font-size: 15px;
    line-height: 1.8;
}

.stButton > button {
    border-radius: 8px;
    font-weight: 700;
    min-height: 42px;
}

div[data-testid="stTextInput"] input {
    border-radius: 8px;
}

div[data-testid="stAlert"] {
    border-radius: 10px;
}

div[data-testid="stMetric"] {
    background: white;
    border: 1px solid #d7e4f5;
    border-radius: 10px;
    padding: 14px;
}

@media (max-width: 900px) {
    .hero {
        padding: 22px;
    }
}
</style>
""", unsafe_allow_html=True)


# ==================================================
# SESSION STATE
# ==================================================

if "scan_history" not in st.session_state:
    st.session_state.scan_history = []

if "scan_result" not in st.session_state:
    st.session_state.scan_result = None


# ==================================================
# URL SCANNER
# ==================================================

def run_scan(url):
    url = url.strip()

    if not url:
        st.warning("Please enter a website URL.")
        return

    candidate = url

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        candidate
    ):
        candidate = "https://" + candidate

    parsed = urlparse(candidate)

    try:
        host = parsed.hostname
    except ValueError:
        host = None

    if (
        not host
        or "." not in host
        or " " in host
        or parsed.scheme.lower() not in ("http", "https")
    ):
        st.session_state.scan_result = {
            "url": url,
            "title": "Invalid URL",
            "message": "Please enter a valid HTTP or HTTPS website address.",
            "level": "warning",
            "time": datetime.now().strftime("%H:%M:%S"),
        }
        return

    try:
        model = load_model()
        result = classify_url(model, candidate)

        if not isinstance(result, dict):
            result = {"model_result": str(result)}

        status = str(
            result.get("model_result")
            or result.get("prediction")
            or result.get("status")
            or result.get("title")
            or "Scan completed"
        )

        combined = (
            status + " " + str(result.get("message", ""))
        ).lower()

        if "phishing" in combined or "potentially suspicious" in combined:
            level = "danger"
        elif "legitimate" in combined or "trusted domain" in combined:
            level = "safe"
        else:
            level = "warning"

        scan = {
            "url": url,
            "title": status,
            "message": str(
                result.get("message")
                or result.get("note")
                or "Review the model result carefully."
            ),
            "level": level,
            "details": result,
            "time": datetime.now().strftime("%H:%M:%S"),
        }

        st.session_state.scan_result = scan
        st.session_state.scan_history.insert(0, scan.copy())

    except FileNotFoundError:
        st.error(
            "Model file not found. Ensure url_text_model_v2.pkl "
            "is in your project folder."
        )

    except Exception as error:
        st.error(f"Unable to scan this URL: {error}")


# ==================================================
# DISPLAY SCAN RESULTS
# ==================================================

def show_result(result):
    if not result:
        return

    st.divider()
    st.subheader("🔎 Scan Result")
    st.write("**URL:**", result["url"])

    if result["level"] == "danger":
        st.error("🚨 " + result["title"])
    elif result["level"] == "safe":
        st.success("✅ " + result["title"])
    else:
        st.warning("⚠️ " + result["title"])

    st.write(result["message"])

    details = result.get("details", {})

    if isinstance(details, dict):
        phishing_score = details.get("phishing_score")
        legitimate_score = details.get("legitimate_score")

        col1, col2 = st.columns(2)

        if phishing_score is not None:
            col1.metric(
                "Phishing Score",
                f"{float(phishing_score):.2f}%"
            )

        if legitimate_score is not None:
            col2.metric(
                "Legitimate Score",
                f"{float(legitimate_score):.2f}%"
            )

        with st.expander("Technical details"):
            st.json(details)

    st.caption(
        "Model predictions are not guarantees. Verify websites "
        "independently before entering sensitive information."
    )


# ==================================================
# SCANNER INPUT
# ==================================================

def scanner_box(key):
    url = st.text_input(
        "Website URL",
        placeholder="https://example.com",
        key=key,
    )

    if st.button(
        "🛡️ Analyze URL",
        key=key + "_button",
        type="primary",
        use_container_width=True,
    ):
        run_scan(url)

    return url


# ==================================================
# SIDEBAR - THREAT INTELLIGENCE REMOVED
# ==================================================

with st.sidebar:
    st.markdown("""
    <div class="brand">
        <div class="brand-icon">🛡️</div>
        <div class="brand-name">
            SENTINEL
            <small>AI Scam Detection</small>
        </div>
    </div>

    <div class="tagline">
        Smarter Detection. Safer Browsing.
    </div>
    """, unsafe_allow_html=True)

    page = st.radio(
        "Navigation",
        [
            "Home",
            "URL Scanner",
            "Phishing Awareness",
            "Model Evaluation",
            "Scan History",
            "About",
        ],
        label_visibility="collapsed",
    )

    st.markdown("---")

    st.markdown("""
    <div class="quote">
        <b>Think before you click.</b><br>
        Your safety is in your hands.
    </div>
    """, unsafe_allow_html=True)


# ==================================================
# HOME
# ==================================================

if page == "Home":

    st.markdown("""
    <div class="hero">
        <h1>Think Before You <span>Click</span></h1>
        <p><b>Detect phishing websites. Stay safe online.</b></p>
        <p>
            Analyze suspicious URLs using your trained machine-learning
            model and learn to recognise common online scam patterns.
        </p>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="panel">
        <h3>🔎 Check a Website URL</h3>
        <p class="subtle">
            Enter a URL below to analyze it with the trained model.
        </p>
    </div>
    """, unsafe_allow_html=True)

    scanner_box("home_url")

    st.markdown("**Try a test URL:**")

    examples = st.columns(3)

    sample_urls = [
        "https://www.google.com",
        "https://cetcell.mahacet.org",
        "http://secure-login-verify-account.example.com",
    ]

    for col, sample in zip(examples, sample_urls):
        with col:
            if st.button(
                sample,
                key="sample_" + sample,
                use_container_width=True,
            ):
                run_scan(sample)

    show_result(st.session_state.scan_result)

    st.markdown("### How Sentinel Works")

    c1, c2, c3 = st.columns(3)

    with c1:
        st.markdown("""
        <div class="feature">
            <h3>🔍 Detect</h3>
            <p>Examine URL patterns that may indicate phishing.</p>
        </div>
        """, unsafe_allow_html=True)

    with c2:
        st.markdown("""
        <div class="feature">
            <h3>🧠 Analyze</h3>
            <p>Use the trained machine-learning model to classify URLs.</p>
        </div>
        """, unsafe_allow_html=True)

    with c3:
        st.markdown("""
        <div class="feature">
            <h3>🛡️ Protect</h3>
            <p>Learn safer browsing habits and recognise scam warning signs.</p>
        </div>
        """, unsafe_allow_html=True)

    st.info(
        "A legitimate prediction does not guarantee that a website is safe."
    )


# ==================================================
# URL SCANNER
# ==================================================

elif page == "URL Scanner":

    st.title("🔎 URL Scanner")

    st.write(
        "Enter a website address to receive a prediction from "
        "the trained AI model."
    )

    scanner_box("scanner_url")
    show_result(st.session_state.scan_result)

    st.markdown("""
    <div class="panel">
        <h3>What the model does</h3>
        <p class="subtle">
            The current model uses character-level TF-IDF features
            and a Logistic Regression classifier. It learns patterns
            from the URL text in its training data. It does not query
            a live threat-intelligence feed.
        </p>
    </div>
    """, unsafe_allow_html=True)


# ==================================================
# PHISHING AWARENESS
# ==================================================

elif page == "Phishing Awareness":

    st.title("🛡️ Phishing Awareness")

    left, right = st.columns(2)

    with left:
        st.markdown("""
        <div class="danger-card">
            <h3>🚨 Warning signs</h3>
            <p>• Misspelled or lookalike domains</p>
            <p>• Unexpected password or payment requests</p>
            <p>• Urgent threats or prize messages</p>
            <p>• Unfamiliar links and attachments</p>
            <p>• Requests for OTPs or recovery codes</p>
        </div>
        """, unsafe_allow_html=True)

    with right:
        st.markdown("""
        <div class="safe-card">
            <h3>🔐 Stay safe online</h3>
            <p>• Type important website addresses yourself</p>
            <p>• Use unique passwords</p>
            <p>• Enable two-factor authentication</p>
            <p>• Verify unexpected requests independently</p>
            <p>• Keep your browser and devices updated</p>
        </div>
        """, unsafe_allow_html=True)

    st.warning(
        "HTTPS encrypts a connection but does not prove a website is genuine."
    )


# ==================================================
# MODEL EVALUATION - GRAPHS WITH EXPLANATIONS
# ==================================================

elif page == "Model Evaluation":

    st.title("📊 Model Evaluation")

    st.write(
        "This page explains how the trained model performed on "
        "the test dataset. The graphs help us understand both "
        "correct predictions and classification errors."
    )

    evaluation = load_evaluation()

    if evaluation:

        report = evaluation["classification_report"]
        cm = evaluation["confusion_matrix"]

        phishing = report["Phishing"]
        legitimate = report["Legitimate"]

        accuracy = float(evaluation["accuracy"])
        phishing_precision = float(phishing["precision"])
        phishing_recall = float(phishing["recall"])
        phishing_f1 = float(phishing["f1-score"])

        # ------------------------------------------
        # PERFORMANCE SUMMARY
        # ------------------------------------------

        st.markdown("## 1. Overall Performance")

        a, b, c = st.columns(3)

        a.metric("Test Accuracy", f"{accuracy * 100:.2f}%")
        b.metric("Training URLs", f'{evaluation["train_samples"]:,}')
        c.metric("Testing URLs", f'{evaluation["test_samples"]:,}')

        st.markdown("""
        <div class="panel">
            <h3>What do these numbers show?</h3>
            <p><b>Test Accuracy:</b> The percentage of test URLs
            that the model classified correctly.</p>
            <p><b>Training URLs:</b> The number of examples used
            to teach the model during training.</p>
            <p><b>Testing URLs:</b> The number of separate examples
            used to evaluate model performance.</p>
            <p class="subtle">A high test score is encouraging, but
            real-world performance may differ when new types of URLs
            are encountered.</p>
        </div>
        """, unsafe_allow_html=True)

        # ------------------------------------------
        # PHISHING METRICS
        # ------------------------------------------

        st.markdown("## 2. Phishing Detection Metrics")

        a, b, c = st.columns(3)

        a.metric("Precision", f"{phishing_precision * 100:.2f}%")
        b.metric("Recall", f"{phishing_recall * 100:.2f}%")
        c.metric("F1-Score", f"{phishing_f1 * 100:.2f}%")

        st.markdown("""
        <div class="panel">
            <h3>How should we understand these metrics?</h3>
            <p><b>Precision:</b> When the model predicts a URL as
            phishing, precision measures how often that prediction
            is correct. Higher precision means fewer false alarms
            among the URLs flagged as phishing.</p>
            <p><b>Recall:</b> Recall measures how many of all actual
            phishing URLs the model successfully identifies. Higher
            recall means fewer phishing examples are missed.</p>
            <p><b>F1-Score:</b> This combines precision and recall
            into one score. It is useful when we want to consider
            both false alarms and missed phishing URLs.</p>
        </div>
        """, unsafe_allow_html=True)

        # ------------------------------------------
        # BAR GRAPH
        # ------------------------------------------

        st.divider()
        st.markdown("## 3. Performance Comparison Graph")

        metrics = {
            "Accuracy": accuracy * 100,
            "Precision": phishing_precision * 100,
            "Recall": phishing_recall * 100,
            "F1-Score": phishing_f1 * 100,
        }

        fig, ax = plt.subplots(figsize=(10, 4.5))

        bars = ax.bar(
            list(metrics.keys()),
            list(metrics.values()),
            color=["#123B63", "#F28C28", "#E76F51", "#2A9D8F"],
            width=0.6,
        )

        ax.set_ylim(0, 110)
        ax.set_ylabel("Score (%)")
        ax.set_title("AI Model Evaluation Scores")
        ax.grid(axis="y", linestyle="--", alpha=0.25)
        ax.set_axisbelow(True)

        for bar, score in zip(bars, metrics.values()):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 2,
                f"{score:.2f}%",
                ha="center",
                va="bottom",
                fontsize=10,
                fontweight="bold",
            )

        fig.tight_layout()
        st.pyplot(fig)
        plt.close(fig)

        st.markdown("""
        <div class="panel">
            <h3>Graph interpretation</h3>
            <p><b>X-axis:</b> The four evaluation measures:
            Accuracy, Precision, Recall and F1-Score.</p>
            <p><b>Y-axis:</b> The value of each measure as a percentage.</p>
            <p><b>Bars:</b> Each bar represents one metric. The value
            printed above it gives the exact score.</p>
            <p><b>How to read it:</b> Compare the heights of the bars
            to see where the model performs strongly and where there
            may be room for improvement.</p>
            <p><b>Why it matters:</b> Accuracy alone does not tell the
            whole story. Recall is important for finding phishing
            examples, while precision helps us understand false alarms.</p>
        </div>
        """, unsafe_allow_html=True)

        # ------------------------------------------
        # CONFUSION MATRIX
        # ------------------------------------------

        st.divider()
        st.markdown("## 4. Confusion Matrix Heatmap")

        st.write(
            "The confusion matrix compares the actual class of each test "
            "URL with the class predicted by the model."
        )

        fig, ax = plt.subplots(figsize=(8, 4.5))

        image = ax.imshow(cm, cmap="Oranges")

        ax.set_xticks([0, 1])
        ax.set_xticklabels(["Phishing", "Legitimate"])

        ax.set_yticks([0, 1])
        ax.set_yticklabels(["Phishing", "Legitimate"])

        ax.set_xlabel("Predicted Class")
        ax.set_ylabel("Actual Class")
        ax.set_title("Actual vs Predicted URL Classes")

        threshold = max(float(max(map(max, cm))), 1) / 2

        for i in range(len(cm)):
            for j in range(len(cm[i])):
                ax.text(
                    j,
                    i,
                    f"{int(cm[i][j]):,}",
                    ha="center",
                    va="center",
                    fontsize=13,
                    fontweight="bold",
                    color="white" if cm[i][j] > threshold else "#172B4D",
                )

        fig.colorbar(image, ax=ax, label="Number of URLs")
        fig.tight_layout()

        st.pyplot(fig)
        plt.close(fig)

        st.markdown("""
        <div class="panel">
            <h3>How to read the heatmap</h3>
            <p><b>Rows:</b> The actual class in the test dataset.</p>
            <p><b>Columns:</b> The class predicted by the model.</p>
            <p><b>Top-left cell:</b> Actual phishing URLs correctly
            predicted as phishing.</p>
            <p><b>Top-right cell:</b> Actual phishing URLs incorrectly
            predicted as legitimate. These are missed phishing cases.</p>
            <p><b>Bottom-left cell:</b> Actual legitimate URLs incorrectly
            predicted as phishing. These are false alarms.</p>
            <p><b>Bottom-right cell:</b> Actual legitimate URLs correctly
            predicted as legitimate.</p>
            <p><b>Cell values:</b> The number of URLs in each category.
            Larger diagonal counts generally indicate more correct
            classifications, while off-diagonal counts show errors.</p>
        </div>
        """, unsafe_allow_html=True)

        st.markdown("### Confusion Matrix Values")

        cm_df = pd.DataFrame(
            cm,
            index=["Actual Phishing", "Actual Legitimate"],
            columns=["Predicted Phishing", "Predicted Legitimate"],
        )

        st.dataframe(cm_df, use_container_width=True)

        # ------------------------------------------
        # CLASSIFICATION REPORT
        # ------------------------------------------

        st.divider()
        st.markdown("## 5. Detailed Classification Report")

        report_df = pd.DataFrame(report).T

        st.dataframe(
            report_df.style.format({
                "precision": "{:.2%}",
                "recall": "{:.2%}",
                "f1-score": "{:.2%}",
            }),
            use_container_width=True,
        )

        st.markdown("""
        <div class="panel">
            <h3>What does the report tell us?</h3>
            <p><b>Phishing row:</b> Shows how effectively the model
            identifies phishing URLs.</p>
            <p><b>Legitimate row:</b> Shows how effectively it identifies
            legitimate URLs.</p>
            <p><b>Support:</b> The number of actual test examples
            belonging to each class.</p>
            <p><b>Macro average:</b> The average score across the
            classes, giving each class equal weight.</p>
            <p><b>Weighted average:</b> The average score weighted
            by the number of examples in each class.</p>
        </div>
        """, unsafe_allow_html=True)

        # ------------------------------------------
        # OVERALL CONCLUSION
        # ------------------------------------------

        st.markdown("## 6. Evaluation Conclusion")

        if accuracy >= 0.90:
            st.success(
                f"The model achieved {accuracy * 100:.2f}% accuracy "
                "on the stored test evaluation."
            )
        else:
            st.info(
                f"The model achieved {accuracy * 100:.2f}% accuracy. "
                "Further testing and improvement may be useful."
            )

        st.markdown("""
        **What we learn from the evaluation:**

        1. Accuracy gives an overall view of correct predictions.
        2. Precision helps measure the reliability of phishing alerts.
        3. Recall helps measure how many phishing URLs are detected.
        4. The confusion matrix reveals both missed phishing cases
           and false alarms.
        5. The classification report compares results for both classes.

        **Important limitation:** These results describe the saved
        test evaluation. They do not guarantee that every new URL will
        be classified correctly or that a website is safe.
        """)

    else:
        st.warning(
            "Evaluation results are missing. Run "
            "python train_url_model_v2.py first, then refresh this page."
        )


# ==================================================
# SCAN HISTORY
# ==================================================

elif page == "Scan History":

    st.title("🕘 Scan History")

    history = st.session_state.scan_history

    if not history:
        st.info("No URLs scanned yet. Try the URL Scanner.")

    else:
        rows = [
            {
                "Time": item["time"],
                "URL": item["url"],
                "Result": item["title"],
            }
            for item in history
        ]

        st.dataframe(
            pd.DataFrame(rows),
            use_container_width=True,
        )

        csv = pd.DataFrame(rows).to_csv(index=False).encode("utf-8")

        st.download_button(
            "Download Scan History",
            data=csv,
            file_name="sentinel_scan_history.csv",
            mime="text/csv",
        )

        if st.button("Clear History"):
            st.session_state.scan_history = []
            st.session_state.scan_result = None
            st.rerun()


# ==================================================
# ABOUT - DETAILED PROJECT EXPLANATION
# ==================================================

elif page == "About":

    st.title("🛡️ About Sentinel")
    st.write(
        "Project details, model selection, technologies and system workflow."
    )

    st.markdown("## 1. Project Overview")

    st.markdown("""
    <div class="panel">
        <h3>Phishing URL Detection Using Machine Learning Techniques</h3>
        <p>
        Sentinel is an educational cybersecurity project designed to
        predict whether a website URL is likely phishing or legitimate.
        Phishing attacks use deceptive links and websites to trick users
        into revealing passwords, banking information or other sensitive data.
        </p>
        <p>
        The application provides a web interface where a user enters a URL,
        receives a model prediction and can review previous scans.
        </p>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("## 2. Problem Statement")

    st.write("""
    Phishing links can imitate genuine websites and may be distributed
    through messages, emails and social media. Users may find it difficult
    to identify suspicious links just by looking at them.

    This project applies machine learning to URL text patterns to help
    identify potentially phishing links before a user interacts with them.
    """)

    st.markdown("## 3. Objectives")

    st.markdown("""
    - Develop a machine-learning-based URL classification system.
    - Train and evaluate a model using labeled URL data.
    - Provide an easy-to-use Streamlit dashboard.
    - Display predictions and available model scores.
    - Record scan history during the current application session.
    - Explain evaluation results using metrics and graphs.
    """)

    st.markdown("## 4. Dataset Description")

    st.markdown("""
    <div class="panel">
        <h3>PhiUSIIL Phishing URL Dataset</h3>
        <p><b>Dataset records:</b> 235,795</p>
        <p><b>Original dataset columns:</b> 56</p>
        <p><b>Purpose:</b> Provide labeled examples for model development
        and evaluation.</p>
        <p>
        The dataset contains URL-related information and class labels.
        The model learns from the examples supplied during training.
        The quality and variety of these examples affect its performance.
        </p>
    </div>
    """, unsafe_allow_html=True)

    st.caption(
        "The 18 selected URL features belong to the feature-based "
        "Random Forest version of the project. The current v2 dashboard "
        "uses the text-based model described below."
    )

    st.markdown("## 5. Model Used in the Current Dashboard")

    st.markdown("""
    <div class="panel">
        <h3>Character-level TF-IDF + Logistic Regression</h3>
        <p><b>TF-IDF:</b> Converts text patterns into numerical features
        that a machine-learning algorithm can process.</p>
        <p><b>Character-level analysis:</b> Examines sequences of
        characters within URL text. These patterns can include unusual
        spellings, symbols and character combinations.</p>
        <p><b>Logistic Regression:</b> A supervised classification
        algorithm that learns a relationship between numerical features
        and labeled classes, then predicts a class for new input.</p>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("### Why use this model?")

    st.markdown("""
    1. **Works with text:** URLs are strings of characters, so text
       vectorization turns them into a useful numerical representation.
    2. **Learns character patterns:** It can learn recurring patterns
       that appear in the training URLs.
    3. **Suitable for binary classification:** It can distinguish
       between two trained classes, such as phishing and legitimate.
    4. **Practical deployment:** The trained model can be saved and
       loaded into a Streamlit application for predictions.
    5. **Supports evaluation:** Predictions can be compared with known
       test labels using accuracy, precision, recall, F1-score and a
       confusion matrix.
    """)

    st.info(
        "Model selection does not prove that this algorithm is always "
        "better than other algorithms. A fair comparison requires "
        "testing models on the same suitable dataset and split."
    )

    st.markdown("## 6. Role of Each Technology")

    tech_data = {
        "Technology": [
            "Python",
            "Pandas",
            "NumPy",
            "Scikit-learn",
            "TF-IDF",
            "Logistic Regression",
            "Joblib",
            "Streamlit",
            "Matplotlib",
        ],
        "Role in the project": [
            "Main programming language.",
            "Handles structured data and evaluation tables.",
            "Supports numerical calculations and arrays.",
            "Provides machine-learning and evaluation tools.",
            "Converts URL text patterns into numerical features.",
            "Predicts the class from the learned features.",
            "Saves and loads the trained model and evaluation data.",
            "Creates the interactive web dashboard.",
            "Draws the performance graphs and confusion matrix.",
        ],
    }

    st.dataframe(
        pd.DataFrame(tech_data),
        use_container_width=True,
        hide_index=True,
    )

    st.markdown("## 7. System Workflow")

    st.markdown("""
    1. **Input:** The user enters a website URL.
    2. **Validation:** The application checks that the input resembles
       a usable web address.
    3. **Model processing:** The URL is passed to the prediction
       function and current trained model.
    4. **Classification:** The model returns a prediction.
    5. **Result display:** The dashboard shows the result and any
       scores returned by the prediction function.
    6. **History:** The scan is added to the current session's history.
    7. **Evaluation:** Stored test results are displayed as metrics,
       graphs and a confusion matrix.
    """)

    st.markdown("## 8. Main Application Modules")

    modules = [
        (
            "Home",
            "Provides the project introduction and quick URL scanning."
        ),
        (
            "URL Scanner",
            "Accepts a URL and displays the model's prediction."
        ),
        (
            "Phishing Awareness",
            "Explains warning signs and safer browsing practices."
        ),
        (
            "Model Evaluation",
            "Displays saved test metrics, a comparison graph, "
            "a confusion matrix and the classification report."
        ),
        (
            "Scan History",
            "Displays scans recorded during the current session "
            "and allows CSV export."
        ),
        (
            "About",
            "Explains the project's purpose, algorithm and technologies."
        ),
    ]

    for title, description in modules:
        with st.expander(title):
            st.write(description)

    st.markdown("## 9. Limitations")

    st.markdown("""
    - Predictions may be incorrect.
    - New phishing patterns may not be represented in the training data.
    - URL text analysis alone cannot verify the entire website.
    - A high model score does not guarantee real-world safety.
    - Scan history is stored in the current session, not a permanent database.
    - The application does not connect to a live threat-intelligence service.
    """)

    st.markdown("## 10. Future Scope")

    st.markdown("""
    - Update the training data regularly.
    - Compare additional machine-learning algorithms.
    - Test the model on newer and independent URL datasets.
    - Integrate trusted, up-to-date threat-intelligence sources.
    - Explore suspicious email, SMS and QR-code detection.
    - Add persistent scan history and downloadable reports.
    """)

    st.markdown("## 11. Project Conclusion")

    st.markdown("""
    Sentinel demonstrates how machine learning can be applied to
    phishing URL classification through an interactive web dashboard.
    It combines text processing, a trained classifier, model evaluation
    and user awareness features. It is a decision-support tool, not a
    guarantee that a website is safe.
    """)


# ==================================================
# FOOTER
# ==================================================

st.divider()

st.caption(
    "SENTINEL | AI Scam Detection — Stay alert. Stay secure. "
    "Educational project; verify websites independently."
)

