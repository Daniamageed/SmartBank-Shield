import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder
from sklearn.impute import SimpleImputer
from sklearn.ensemble import RandomForestClassifier
import joblib, json
cols = ["srcip","sport","dstip","dsport","proto","state","dur","sbytes","dbytes","sttl","dttl","sloss","dloss","service","Sload","Dload","Spkts","Dpkts","swin","dwin","stcpb","dtcpb","smeansz","dmeansz","trans_depth","res_bdy_len","Sjit","Djit","Stime","Ltime","Sintpkt","Dintpkt","tcprtt","synack","ackdat","is_sm_ips_ports","ct_state_ttl","ct_flw_http_mthd","is_ftp_login","ct_ftp_cmd","ct_srv_src","ct_srv_dst","ct_dst_ltm","ct_src_ltm","ct_src_dport_ltm","ct_dst_sport_ltm","ct_dst_src_ltm","attack_cat","label"]
df = pd.read_csv("UNSW-NB15_3.csv", header=None, low_memory=False)
df.columns = cols
features = [c for c in cols if c not in ["srcip","dstip","Stime","Ltime","attack_cat","label"]]
X, y = df[features].copy(), df["label"].astype(int)
cat = ["proto","state","service"]
num = [c for c in features if c not in cat]
for c in cat:
    X[c] = X[c].astype("string").str.strip().replace({"": pd.NA, "-": "unknown"})
for c in num:
    X[c] = pd.to_numeric(X[c], errors="coerce")
Xt, Xv, yt, yv = train_test_split(X,y,test_size=.2,random_state=42,stratify=y)
prep = ColumnTransformer([("num",SimpleImputer(strategy="median"),num),("cat",Pipeline([("imputer",SimpleImputer(strategy="most_frequent")),("encoder",OrdinalEncoder(handle_unknown="use_encoded_value",unknown_value=-1))]),cat)])
pipe = Pipeline([("preprocessor",prep),("classifier",RandomForestClassifier(n_estimators=160,max_depth=24,min_samples_leaf=2,class_weight="balanced_subsample",n_jobs=-1,random_state=42))])
pipe.fit(Xt,yt)
joblib.dump({"model":pipe,"feature_columns":features,"categorical_columns":cat,"numeric_columns":num,"target":"label","class_names":{"0":"normal","1":"attack"}}, "unsw_nb15_random_forest.joblib", compress=3)
print("Saved unsw_nb15_random_forest.joblib")
