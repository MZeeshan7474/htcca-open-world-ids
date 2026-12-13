"""Rebuild deterministic synthetic flow replay data. No packets or live network access."""
import json, pathlib
import numpy as np
from scipy.stats import genpareto
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from sklearn.linear_model import LogisticRegression

ROOT=pathlib.Path(__file__).parent
FEATURES=['log_duration','log_packets','log_bytes','mean_packet_size','iat_variability','reverse_ratio','burstiness','destination_diversity','syn_ratio','payload_variability']
CLASSES=['BENIGN','DoS','DDoS','PortScan','BruteForce','Botnet','WebAttack']
SCORES=['Entropy','MSP','Margin','Energy','Prototype','PCA','EVT']
# Illustrative standardized flow-behavior profiles, not measured attack signatures.
MEANS=np.array([[0,0,0,0,0,0,0,0,0,0], [1.8,3.2,2.6,.6,-1.0,-1.1,2.4,-.6,1.4,-.5], [.8,2.7,1.9,-.5,-.4,-1.5,2.0,2.8,2.0,-.7], [-1.1,-1.3,-1.7,-1.2,.8,-.9,.6,2.5,1.7,-1.1], [-.2,.3,-.1,-.3,.8,.6,.8,-.3,.2,.7], [.15,.05,-.1,.1,.35,-.1,.35,.35,.05,-.1], [.3,.15,.5,.5,.1,.4,.3,-.1,-.1,1.0]])

def generate(rng,c,n):
    x=rng.normal(0,.74,(n,len(FEATURES)))+MEANS[c]
    x[:,2]+=.34*(x[:,1]-MEANS[c,1]); x[:,6]+=.27*(x[:,1]-MEANS[c,1]); x[:,3]+=.20*(x[:,2]-MEANS[c,2]);
    # Benign multimodality and occasional uncommon flows.
    if c==0:
        x+=rng.choice([0.,1.],n,p=[.84,.16])[:,None]*np.array([.8,1.2,1.1,.3,.4,.2,.6,.1,.1,.5])
    return x

def quant(a,q): return float(np.quantile(a,q,method='higher'))
def fit_fold(hold):
    rng=np.random.default_rng(2027+hold); known=[c for c in range(len(CLASSES)) if c!=hold]
    def split(n,nb):
        return np.concatenate([generate(rng,c,nb if c==0 else n) for c in known]),np.concatenate([np.full(nb if c==0 else n,c) for c in known])
    train,y=split(650,2200); cal,cy=split(240,650); benign=generate(rng,0,2200)
    scaler=StandardScaler().fit(train); train=scaler.transform(train); cal=scaler.transform(cal); benign=scaler.transform(benign)
    rf=RandomForestClassifier(n_estimators=100,min_samples_leaf=3,random_state=hold,n_jobs=2).fit(train,y)
    cent=np.stack([train[y==c].mean(0) for c in known]); pca=PCA(n_components=5).fit(train[y==0]);
    def dist(x): return np.sqrt(np.mean((x[:,None,:]-cent[None,:,:])**2,axis=2))
    td=dist(train); tails=[]
    for j,c in enumerate(known):
        dd=td[y==c,j]; u=np.quantile(dd,.9); shape,_,scale=genpareto.fit(dd[dd>u]-u,floc=0); tails.append((u,np.clip(shape,-.4,.8),max(scale,1e-5)))
    def raw(x):
        p=rf.predict_proba(x); d=dist(x); order=np.sort(p,axis=1); z=np.log(np.maximum(p,1e-12)); nearest=d.argmin(1); evt=np.zeros(len(x));
        for j,(u,sh,sc) in enumerate(tails):
            mask=nearest==j; evt[mask]=np.where(d[mask,j]>u,genpareto.cdf(np.maximum(0,d[mask,j]-u),sh,scale=sc),0)
        s=np.column_stack([-(p*z).sum(1),1-order[:,-1],1-(order[:,-1]-order[:,-2]),-1.5*np.log(np.exp(z/1.5).sum(1)),d.min(1),np.mean((x-pca.inverse_transform(pca.transform(x)))**2,axis=1),evt]); return s,p,d
    bs,_,_=raw(benign); cs,cp,cd=raw(cal); sorted_b=np.sort(bs,axis=0)
    def percentile(s): return np.column_stack([np.searchsorted(sorted_b[:,j],s[:,j],side='right')/len(bs) for j in range(len(SCORES))])
    bn=percentile(bs); cn=percentile(cs); pseudo=(rf.classes_[cp.argmax(1)]!=cy)|np.any(cs>=np.quantile(cs,.85,axis=0),axis=1)
    def weights(cols):
        m=LogisticRegression(class_weight='balanced',max_iter=400).fit(np.vstack([bn[:,cols],cn[pseudo][:,cols]]),np.r_[np.zeros(len(bn)),np.ones(pseudo.sum())]); w=np.maximum(m.coef_[0],0)+.03; w/=w.sum(); out=np.zeros(7); out[cols]=w; return out
    ws={'hybrid':weights(list(range(7))),'noenergy':weights([0,1,2,4,5,6]),'entropy':np.array([1.,0,0,0,0,0,0])}
    qs=np.array([quant((1-cp[:,j]+.1*cd[:,j])[cy==c],.9) for j,c in enumerate(known)])
    thresholds={k:{str(a):quant(bn@w,1-a/100) for a in [.1,.5,1,5]} for k,w in ws.items()}
    pools={}
    for c in range(len(CLASSES)):
        x=generate(rng,c,450 if c==0 else 220); s,p,d=raw(scaler.transform(x)); n=percentile(s); sets=(1-p+.1*d)<=qs; pred=p.argmax(1)
        pools[CLASSES[c]]=[{'e':np.round(n[i],5).tolist(),'s':{k:round(float(n[i]@w),8) for k,w in ws.items()},'p':CLASSES[known[pred[i]]],'c':round(float(p[i,pred[i]]),4),'set':[CLASSES[known[j]] for j in np.flatnonzero(sets[i])], 'f':np.round(x[i],2).tolist()} for i in range(len(x))]
    return {'heldout':CLASSES[hold],'weights':{k:w.tolist() for k,w in ws.items()},'thresholds':thresholds,'pools':pools,'trainCount':len(train),'benignCalCount':len(benign),'classCalCount':len(cal)}

if __name__=='__main__':
    folds={CLASSES[h]:fit_fold(h) for h in range(1,len(CLASSES))}
    data={'features':FEATURES,'scores':SCORES,'classes':CLASSES,'folds':folds}
    (ROOT/'data.js').write_text('const DEMO_DATA='+json.dumps(data,separators=(',',':'))+';\n')
    print('Generated',len(folds),'independent family holdouts')
