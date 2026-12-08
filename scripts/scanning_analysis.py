"""Extra analysis: why did MBGWO lose recall on the scanning class?
Needs NF-ToN-IoT-v3_2pct.csv (created by the notebook) in the same folder. Takes ~3 minutes.
It prints (1) what scanning flows were predicted as with all features vs the 7 MBGWO features,
(2) the top features that separate scanning from Benign and whether MBGWO kept them."""
import pandas as pd, numpy as np, time
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
df=pd.read_csv('NF-ToN-IoT-v3_2pct.csv')
df=df.drop(columns=['IPV4_SRC_ADDR','IPV4_DST_ADDR','FLOW_START_MILLISECONDS','FLOW_END_MILLISECONDS','Label']).drop_duplicates().reset_index(drop=True)
FEATS=[c for c in df.columns if c!='Attack']
X=df[FEATS].values.astype('float32'); y=df['Attack'].values
Xtr,Xte,ytr,yte=train_test_split(X,y,test_size=.2,stratify=y,random_state=42)
m7=['IN_BYTES','IN_PKTS','OUT_BYTES','CLIENT_TCP_FLAGS','DURATION_OUT','TCP_WIN_MAX_OUT','DNS_QUERY_TYPE']
c7=[FEATS.index(f) for f in m7]
res={}
for name,cols in [('all',list(range(len(FEATS)))),('mbgwo7',c7)]:
    t=time.time()
    rf=RandomForestClassifier(n_estimators=100,random_state=42,n_jobs=-1).fit(Xtr[:,cols],ytr)
    res[name]=rf.predict(Xte[:,cols]); print(name,'done',round(time.time()-t),'s',flush=True)
sc=(yte=='scanning'); n=sc.sum()
print('\nscanning test flows:',n)
for name,p in res.items():
    s=pd.Series(p[sc]).value_counts()
    print(f'\n[{name}] scanning flows were predicted as:'); print(s.to_string())
print('\nBenign correctly predicted: all',int(((yte=='Benign')&(res['all']=='Benign')).sum()),' mbgwo7',int(((yte=='Benign')&(res['mbgwo7']=='Benign')).sum()))
# which features separate scanning from Benign?
mask=(y=='scanning')|(y=='Benign')
Xs=X[mask]; ys=(y[mask]=='scanning').astype(int)
rng=np.random.default_rng(0); idx=rng.choice(len(Xs),size=min(80000,len(Xs)),replace=False)
rf=RandomForestClassifier(n_estimators=60,random_state=0,n_jobs=-1).fit(Xs[idx],ys[idx])
imp=pd.Series(rf.feature_importances_,index=FEATS).sort_values(ascending=False).head(10)
print('\nTop 10 features separating scanning from Benign (binary RF):')
for f,v in imp.items(): print(f'  {f:32s} {v:.3f}  {"<- kept by MBGWO" if f in m7 else "(dropped by MBGWO)"}')
print('\nFeature means (Benign vs scanning):')
for f in list(imp.index[:6]):
    j=FEATS.index(f); print(f'  {f:32s} benign {X[y=="Benign"][:,j].mean():12.2f}  scanning {X[y=="scanning"][:,j].mean():12.2f}')
