from flask import Flask,request,jsonify
from flask_cors import CORS
import hashlib
import requests
import os
from dotenv import load_dotenv

load_dotenv()
app=Flask(__name__)

CORS(app,origins=[os.getenv('FRONTEND_URL','http://localhost:5173')])

@app.route('/api/check-breach',methods=['POST'])
def check_breach():
    try:
        data=request.get_json()
        password=data.get('password')
        if not password:
            return jsonify({'error':'Password Required'}),400
        sha1_hash=hashlib.sha1(password.encode()).hexdigest().upper()
        hash_prefix=sha1_hash[:5]
        hash_suffix=sha1_hash[5:]

        response=requests.get(f'https://api.pwnedpasswords.com/range/{hash_prefix}',timeout=10,headers={'User-Agent':'Password-Security-Dashboard'})
        if response.status_code!=200:
            return jsonify({'error':'API request failed'}),500
        
        lines=response.text.strip().split('\n')
        for line in lines:
            if ':' in line:
                suffix,count=line.strip().split(':')
                if suffix==hash_suffix:
                    return jsonify({
                        'breached': True,
                        'count': int(count),
                        'hashPrefix': hash_prefix,
                        'totalChecked': len(lines)
                    })
        return jsonify({
            'breached':False,
            'count':0,
            'hashPrefix':hash_prefix,
            'totalChecked':len(lines)
        })
    except Exception as e:
        print(f'Breach check error:{e}')
        return jsonify({'error':'Failed to check breach status'}),500
    
if __name__=='__main__':
    app.run(debug=True,port=int(os.getenv('PORT',5000)))

