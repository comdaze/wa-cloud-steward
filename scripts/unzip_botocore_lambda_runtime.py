import os
import gzip
import shutil

import botocore

lambda_runtime_file_path = os.path.join(
    os.path.dirname(botocore.__file__),
    'data',
    'lambda',
    '2015-03-31',
    'service-2.json'
)

if not os.path.isfile(lambda_runtime_file_path):
    if os.path.isfile(lambda_runtime_file_path + '.gz'):
        with gzip.open(lambda_runtime_file_path + '.gz', 'rb') as f_in:
            with open(lambda_runtime_file_path, 'wb') as f_out:
                shutil.copyfileobj(f_in, f_out)
    else:
        print("Lambda Runtime file not found.")

