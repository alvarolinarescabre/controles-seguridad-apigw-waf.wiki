# Controles de Seguridad Protección de API Gateway con WAF, CloudFront y Lambda Authorizer

Este documento es autocontenido: incluye las 3 plantillas CloudFormation en el
orden exacto en que se despliegan, con los comandos y las señales explícitas de
**🔁 cuándo hay que volver a desplegar** una de ellas.

---

## Objetivos

- Proteger un API Gateway REGIONAL con AWS WAF a través de CloudFront
- Identificar y limitar el consumo de clientes B2B con API Keys + Usage Plans
- Evitar que un atacante se salte CloudFront invocando directamente el endpoint `execute-api`, usando un Lambda Authorizer con header secreto
- Entender por qué el WAF de CloudFront exige `us-east-1` y cómo resolver la dependencia circular dominio↔WAF sin bloquear el despliegue

## Arquitectura

```
Partner ──HTTPS──▶ CloudFront ──▶ WAF (WebACL, us-east-1)
                        │
                        ▼
              API Gateway REGIONAL (eu-west-1)
                        │
              Lambda Authorizer (valida header secreto)
                        │
                        ▼
                 Lambda backend (demo)
```

## Prerrequisitos

- AWS CLI configurado, región por defecto `eu-west-1`
- Permisos para CloudFormation, API Gateway, Lambda, CloudFront, WAFv2, IAM
- `openssl` disponible en tu shell

## Mapa de despliegues (orden real)

| # | Plantilla | Región | Se despliega... |
|---|---|---|---|
| 1 | `00-backend` | `eu-west-1` | Una vez |
| 2 | `01-waf` | `us-east-1` | **Dos veces** — 1ª sin dominio, 2ª (🔁) con el dominio real de CloudFront |
| 3 | `02-cloudfront-authorizer` | `eu-west-1` | Una vez |
| 4 | *(comandos CLI, sin plantilla)* | `eu-west-1` | Asociar el Authorizer al método |

---

## FASE 0 — Backend de práctica (`eu-west-1`)

Un API Gateway REGIONAL con un Lambda backend simple que simula tu "API de partners".

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  FASE 0 - Backend de práctica: API Gateway REGIONAL + Lambda simple.
  Simula el "API de partners" que protegeremos en las fases siguientes.
  Región: eu-west-1

Resources:

  PartnersFunctionRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: lambda.amazonaws.com
            Action: sts:AssumeRole
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole

  PartnersFunction:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: practica-waf-partners-backend
      Runtime: python3.12
      Handler: index.handler
      Role: !GetAtt PartnersFunctionRole.Arn
      Timeout: 5
      Code:
        ZipFile: |
          import json

          def handler(event, context):
              return {
                  "statusCode": 200,
                  "headers": {"Content-Type": "application/json"},
                  "body": json.dumps({
                      "message": "Acceso correcto al API de partners",
                      "path": event.get("path"),
                      "sourceIp": event.get("requestContext", {}).get("identity", {}).get("sourceIp")
                  })
              }

  PartnersApi:
    Type: AWS::ApiGateway::RestApi
    Properties:
      Name: practica-waf-partners-api
      EndpointConfiguration:
        Types:
          - REGIONAL

  PartnersResource:
    Type: AWS::ApiGateway::Resource
    Properties:
      RestApiId: !Ref PartnersApi
      ParentId: !GetAtt PartnersApi.RootResourceId
      PathPart: partners

  PartnersMethod:
    Type: AWS::ApiGateway::Method
    Properties:
      RestApiId: !Ref PartnersApi
      ResourceId: !Ref PartnersResource
      HttpMethod: GET
      AuthorizationType: NONE
      ApiKeyRequired: true
      Integration:
        Type: AWS_PROXY
        IntegrationHttpMethod: POST
        Uri: !Sub arn:aws:apigateway:${AWS::Region}:lambda:path/2015-03-31/functions/${PartnersFunction.Arn}/invocations

  PartnersFunctionPermission:
    Type: AWS::Lambda::Permission
    Properties:
      FunctionName: !Ref PartnersFunction
      Action: lambda:InvokeFunction
      Principal: apigateway.amazonaws.com
      SourceArn: !Sub arn:aws:execute-api:${AWS::Region}:${AWS::AccountId}:${PartnersApi}/*/*

  PartnersDeployment:
    Type: AWS::ApiGateway::Deployment
    DependsOn: PartnersMethod
    Properties:
      RestApiId: !Ref PartnersApi

  PartnersStage:
    Type: AWS::ApiGateway::Stage
    Properties:
      RestApiId: !Ref PartnersApi
      DeploymentId: !Ref PartnersDeployment
      StageName: prod

Outputs:
  ApiId:
    Value: !Ref PartnersApi
    Export:
      Name: practica-waf-api-id

  ResourceId:
    Value: !Ref PartnersResource
    Export:
      Name: practica-waf-resource-id

  InvokeUrlDirect:
    Description: Endpoint directo (SIN protección) - lo usaremos para demostrar el bypass
    Value: !Sub https://${PartnersApi}.execute-api.${AWS::Region}.amazonaws.com/prod/partners
```

Guarda lo de arriba como `00-backend-eu-west-1.yaml` y despliega:

```bash
aws cloudformation deploy \
  --template-file 00-backend-eu-west-1.yaml \
  --stack-name practica-waf-backend \
  --region eu-west-1 \
  --capabilities CAPABILITY_IAM
```

Comprueba el endpoint directo (aún sin proteger):

```bash
DIRECT_URL=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-backend \
  --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='InvokeUrlDirect'].OutputValue" \
  --output text)

curl -i "$DIRECT_URL"
```

**Resultado esperado:** `403 Forbidden` — el método exige API Key y aún no tienes ninguna.

---

## FASE 1 — WAF en `us-east-1` (1er despliegue, SIN dominio)

CloudFront todavía no existe, así que no tenemos su dominio. Esta plantilla lo
contempla: si `AllowedDomain` va vacío, la regla `EnforceHostHeader` se omite
automáticamente y el resto del WebACL se crea igual.

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  WAF WebACL para proteger CloudFront delante de API Gateway (partners B2B).
  DEBE desplegarse en us-east-1, independientemente de la región del resto de la infra.

Parameters:
  AllowedDomain:
    Type: String
    Description: >
      Dominio de CloudFront a exigir en el header Host (ej. dxxxx.cloudfront.net
      o tu dominio custom). Déjalo VACÍO en el primer despliegue si CloudFront aún
      no existe: la regla EnforceHostHeader se omite automáticamente y el WebACL
      se crea igualmente con el resto de reglas. Vuelve a desplegar este stack con
      el valor relleno en cuanto tengas el dominio (ver FASE 2.5 más abajo).
    Default: ''

  RateLimitPerIP:
    Type: Number
    Description: Máximo de requests por IP en ventana de 5 minutos
    Default: 2000

Conditions:
  HasAllowedDomain: !Not [!Equals [!Ref AllowedDomain, '']]

Resources:

  WebACL:
    Type: AWS::WAFv2::WebACL
    Properties:
      Name: partners-api-cloudfront-waf
      Scope: CLOUDFRONT
      DefaultAction:
        Allow: {}
      VisibilityConfig:
        SampledRequestsEnabled: true
        CloudWatchMetricsEnabled: true
        MetricName: partners-api-cloudfront-waf

      # NOTA: CloudFormation no garantiza que Fn::If + AWS::NoValue omitan un
      # elemento suelto dentro de una lista (eso solo está soportado para
      # propiedades). Por eso aquí se condiciona la lista Rules COMPLETA en dos
      # variantes: con EnforceHostHeader (si AllowedDomain tiene valor) o sin ella
      # (si está vacío). Es más verboso pero es el patrón fiable.
      Rules: !If
        - HasAllowedDomain
        - # ── Variante CON regla de Host (AllowedDomain relleno) ──
          - Name: EnforceHostHeader
            Priority: 0
            Action:
              Block: {}
            Statement:
              NotStatement:
                Statement:
                  ByteMatchStatement:
                    FieldToMatch:
                      SingleHeader:
                        Name: host
                    PositionalConstraint: EXACTLY
                    SearchString: !Ref AllowedDomain
                    TextTransformations:
                      - Priority: 0
                        Type: LOWERCASE
            VisibilityConfig:
              SampledRequestsEnabled: true
              CloudWatchMetricsEnabled: true
              MetricName: EnforceHostHeader

          - Name: RateLimitPerIP
            Priority: 1
            Action:
              Block: {}
            Statement:
              RateBasedStatement:
                Limit: !Ref RateLimitPerIP
                AggregateKeyType: IP
            VisibilityConfig:
              SampledRequestsEnabled: true
              CloudWatchMetricsEnabled: true
              MetricName: RateLimitPerIP

          - Name: AWS-AWSManagedRulesCommonRuleSet
            Priority: 2
            OverrideAction:
              None: {}
            Statement:
              ManagedRuleGroupStatement:
                VendorName: AWS
                Name: AWSManagedRulesCommonRuleSet
            VisibilityConfig:
              SampledRequestsEnabled: true
              CloudWatchMetricsEnabled: true
              MetricName: AWS-AWSManagedRulesCommonRuleSet

          - Name: AWS-AWSManagedRulesAmazonIpReputationList
            Priority: 3
            OverrideAction:
              None: {}
            Statement:
              ManagedRuleGroupStatement:
                VendorName: AWS
                Name: AWSManagedRulesAmazonIpReputationList
            VisibilityConfig:
              SampledRequestsEnabled: true
              CloudWatchMetricsEnabled: true
              MetricName: AWS-AWSManagedRulesAmazonIpReputationList

        - # ── Variante SIN regla de Host (AllowedDomain vacío, CloudFront aún no existe) ──
          - Name: RateLimitPerIP
            Priority: 1
            Action:
              Block: {}
            Statement:
              RateBasedStatement:
                Limit: !Ref RateLimitPerIP
                AggregateKeyType: IP
            VisibilityConfig:
              SampledRequestsEnabled: true
              CloudWatchMetricsEnabled: true
              MetricName: RateLimitPerIP

          - Name: AWS-AWSManagedRulesCommonRuleSet
            Priority: 2
            OverrideAction:
              None: {}
            Statement:
              ManagedRuleGroupStatement:
                VendorName: AWS
                Name: AWSManagedRulesCommonRuleSet
            VisibilityConfig:
              SampledRequestsEnabled: true
              CloudWatchMetricsEnabled: true
              MetricName: AWS-AWSManagedRulesCommonRuleSet

          - Name: AWS-AWSManagedRulesAmazonIpReputationList
            Priority: 3
            OverrideAction:
              None: {}
            Statement:
              ManagedRuleGroupStatement:
                VendorName: AWS
                Name: AWSManagedRulesAmazonIpReputationList
            VisibilityConfig:
              SampledRequestsEnabled: true
              CloudWatchMetricsEnabled: true
              MetricName: AWS-AWSManagedRulesAmazonIpReputationList

Outputs:
  WebACLArn:
    Description: ARN del WebACL - necesario para el stack de CloudFront (cross-region)
    Value: !GetAtt WebACL.Arn
    Export:
      Name: partners-api-webacl-arn

  WebACLId:
    Value: !Ref WebACL
    Export:
      Name: partners-api-webacl-id

  HostHeaderRuleStatus:
    Description: Indica si la regla EnforceHostHeader quedó activa en este despliegue
    Value: !If
      - HasAllowedDomain
      - !Sub 'ACTIVA - exige Host = ${AllowedDomain}'
      - 'OMITIDA - AllowedDomain vacío, redeploy con el dominio de CloudFront cuando lo tengas'
```

Guarda lo de arriba como `01-waf-us-east-1.yaml` y despliega **sin** `AllowedDomain`:

```bash
aws cloudformation deploy \
  --template-file 01-waf-us-east-1.yaml \
  --stack-name practica-waf-acl \
  --region us-east-1 \
  --parameter-overrides RateLimitPerIP=2000
```

Comprueba que la regla de Host quedó omitida (es lo esperado en este punto):

```bash
aws cloudformation describe-stacks \
  --stack-name practica-waf-acl --region us-east-1 \
  --query "Stacks[0].Outputs[?OutputKey=='HostHeaderRuleStatus'].OutputValue" --output text
# → OMITIDA - AllowedDomain vacío...
```

Guarda el ARN del WebACL, lo necesitas en la Fase 2:

```bash
WEBACL_ARN=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-acl \
  --region us-east-1 \
  --query "Stacks[0].Outputs[?OutputKey=='WebACLArn'].OutputValue" \
  --output text)

echo $WEBACL_ARN
```

---

## FASE 2 — CloudFront + Authorizer + Usage Plan (`eu-west-1`)

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  FASE 2 - CloudFront (con el dominio *.cloudfront.net, sin ACM/DNS custom para
  agilizar la práctica) + Lambda Authorizer (header secreto) + Usage Plan + API Keys
  de dos partners. Importa el ApiId de la Fase 0 automáticamente.
  Región: eu-west-1

Parameters:
  StageName:
    Type: String
    Default: prod

  WebACLArn:
    Type: String
    Description: ARN del WebACL de la Fase 1 (stack en us-east-1). Cópialo del Output.

  OriginSecretHeaderValue:
    Type: String
    NoEcho: true
    Description: Genera uno con - openssl rand -hex 32

Resources:

  UsagePlan:
    Type: AWS::ApiGateway::UsagePlan
    Properties:
      UsagePlanName: practica-waf-usage-plan
      ApiStages:
        - ApiId: !ImportValue practica-waf-api-id
          Stage: !Ref StageName
      Throttle:
        RateLimit: 5
        BurstLimit: 10
      Quota:
        Limit: 1000
        Period: MONTH

  PartnerAApiKey:
    Type: AWS::ApiGateway::ApiKey
    Properties:
      Name: practica-partner-a-key
      Enabled: true

  PartnerAUsagePlanKey:
    Type: AWS::ApiGateway::UsagePlanKey
    Properties:
      KeyId: !Ref PartnerAApiKey
      KeyType: API_KEY
      UsagePlanId: !Ref UsagePlan

  PartnerBApiKey:
    Type: AWS::ApiGateway::ApiKey
    Properties:
      Name: practica-partner-b-key
      Enabled: true

  PartnerBUsagePlanKey:
    Type: AWS::ApiGateway::UsagePlanKey
    Properties:
      KeyId: !Ref PartnerBApiKey
      KeyType: API_KEY
      UsagePlanId: !Ref UsagePlan

  # ── Lambda Authorizer: exige el header secreto que solo pondrá CloudFront ──
  OriginCheckAuthorizerRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: lambda.amazonaws.com
            Action: sts:AssumeRole
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole

  OriginCheckAuthorizerFunction:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: practica-waf-origin-check-authorizer
      Runtime: python3.12
      Handler: index.handler
      Role: !GetAtt OriginCheckAuthorizerRole.Arn
      Timeout: 5
      Environment:
        Variables:
          EXPECTED_SECRET: !Ref OriginSecretHeaderValue
      Code:
        ZipFile: |
          import os

          def handler(event, context):
              # IMPORTANTE: en API REST (v1) los headers del evento conservan
              # el case original (p.ej. "X-Origin-Verify"), a diferencia de
              # API HTTP (v2) que los normaliza a minúsculas. Normalizamos
              # nosotros mismos para no depender de cómo llegue el header.
              raw_headers = event.get("headers", {}) or {}
              headers = {k.lower(): v for k, v in raw_headers.items()}
              incoming = headers.get("x-origin-verify", "")
              expected = os.environ["EXPECTED_SECRET"]
              effect = "Allow" if incoming == expected else "Deny"
              return {
                  "principalId": "cloudfront-origin",
                  "policyDocument": {
                      "Version": "2012-10-17",
                      "Statement": [{
                          "Action": "execute-api:Invoke",
                          "Effect": effect,
                          "Resource": event["methodArn"]
                      }]
                  }
              }

  OriginCheckAuthorizer:
    Type: AWS::ApiGateway::Authorizer
    Properties:
      Name: practica-origin-check-authorizer
      RestApiId: !ImportValue practica-waf-api-id
      Type: REQUEST
      IdentitySource: method.request.header.X-Origin-Verify
      AuthorizerUri: !Sub arn:aws:apigateway:${AWS::Region}:lambda:path/2015-03-31/functions/${OriginCheckAuthorizerFunction.Arn}/invocations
      AuthorizerResultTtlInSeconds: 0   # 0 en la práctica para ver cambios al instante; en producción sube esto

  OriginCheckAuthorizerPermission:
    Type: AWS::Lambda::Permission
    Properties:
      FunctionName: !Ref OriginCheckAuthorizerFunction
      Action: lambda:InvokeFunction
      Principal: apigateway.amazonaws.com
      SourceArn: !Sub
        - arn:aws:execute-api:${AWS::Region}:${AWS::AccountId}:${ApiId}/authorizers/${OriginCheckAuthorizer}
        - ApiId: !ImportValue practica-waf-api-id

  # ── CloudFront Distribution (dominio *.cloudfront.net, sin ACM) ──
  CloudFrontDistribution:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        Comment: Practica WAF - CloudFront delante del API de partners
        WebACLId: !Ref WebACLArn
        Origins:
          - Id: apigw-origin
            DomainName: !Sub
              - ${ApiId}.execute-api.${AWS::Region}.amazonaws.com
              - ApiId: !ImportValue practica-waf-api-id
            OriginPath: !Sub /${StageName}
            CustomOriginConfig:
              OriginProtocolPolicy: https-only
              OriginSSLProtocols:
                - TLSv1.2
            OriginCustomHeaders:
              - HeaderName: X-Origin-Verify
                HeaderValue: !Ref OriginSecretHeaderValue
        DefaultCacheBehavior:
          TargetOriginId: apigw-origin
          ViewerProtocolPolicy: redirect-to-https
          AllowedMethods:
            - GET
            - HEAD
            - OPTIONS
            - PUT
            - POST
            - PATCH
            - DELETE
          CachedMethods:
            - GET
            - HEAD
          CachePolicyId: 4135ea2d-6df8-44a3-9df3-4b5a84be39ad          # Managed-CachingDisabled
          OriginRequestPolicyId: b689b0a8-53d0-40ab-baf2-68738e2966ac  # Managed-AllViewerExceptHostHeader

Outputs:
  CloudFrontDomain:
    Value: !Sub https://${CloudFrontDistribution.DomainName}/partners

  DirectEndpointForBypassTest:
    Description: Usa este endpoint para demostrar que sin CloudFront, el Authorizer bloquea
    Value: !Sub
      - https://${ApiId}.execute-api.${AWS::Region}.amazonaws.com/${StageName}/partners
      - ApiId: !ImportValue practica-waf-api-id

  PartnerAKeyId:
    Value: !Ref PartnerAApiKey

  PartnerBKeyId:
    Value: !Ref PartnerBApiKey

  AuthorizerId:
    Value: !Ref OriginCheckAuthorizer
    Description: Necesario en la Fase 3 para asociar el Authorizer al método GET /partners
```

Guarda lo de arriba como `02-cloudfront-authorizer-eu-west-1.yaml`.

Genera el secreto de origen:

```bash
SECRET=$(openssl rand -hex 32)
```

Despliega, pasando el `WEBACL_ARN` que guardaste en la Fase 1:

```bash
aws cloudformation deploy \
  --template-file 02-cloudfront-authorizer-eu-west-1.yaml \
  --stack-name practica-waf-edge \
  --region eu-west-1 \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides \
      WebACLArn=$WEBACL_ARN \
      OriginSecretHeaderValue=$SECRET
```

> ⏳ La distribución de CloudFront tarda entre 5 y 15 minutos en propagar
> (`Status: InProgress` → `Deployed`). Aprovecha este tiempo para revisar el
> código del Lambda Authorizer y entender qué valida.

---

## 🔁 FASE 2.5 — REDESPLIEGUE del stack de la FASE 1 (ahora SÍ con dominio)

**Esto es obligatorio si quieres que la regla `EnforceHostHeader` funcione de
verdad.** Ahora que CloudFront ya existe, tienes su dominio real:

```bash
CF_DOMAIN=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='CloudFrontDomain'].OutputValue" --output text \
  | sed -E 's|https://([^/]+)/.*|\1|')

echo $CF_DOMAIN
```

Vuelve a desplegar **el mismo stack `01-waf-us-east-1.yaml` de la Fase 1**
(misma plantilla, mismo `--stack-name`), pero ahora **con** `AllowedDomain`:

```bash
aws cloudformation deploy \
  --template-file 01-waf-us-east-1.yaml \
  --stack-name practica-waf-acl \
  --region us-east-1 \
  --parameter-overrides AllowedDomain=$CF_DOMAIN RateLimitPerIP=2000
```

Verifica que ahora la regla quedó activa:

```bash
aws cloudformation describe-stacks \
  --stack-name practica-waf-acl --region us-east-1 \
  --query "Stacks[0].Outputs[?OutputKey=='HostHeaderRuleStatus'].OutputValue" --output text
# → ACTIVA - exige Host = dxxxxxxxxxxxxx.cloudfront.net
```

> No hace falta volver a tocar el stack de la Fase 2: el `WebACLArn` no cambia
> al redesplegar la Fase 1 (el WebACL se actualiza in-place, no se recrea).

---

## FASE 3 — Asociar el Authorizer al método (solo CLI, sin plantilla)

El Authorizer se crea en la Fase 2 pero no se asocia automáticamente al
método (a propósito, para no romper métodos existentes en un API real).

```bash
API_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-backend --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='ApiId'].OutputValue" --output text)

RESOURCE_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-backend --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='ResourceId'].OutputValue" --output text)

AUTHORIZER_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='AuthorizerId'].OutputValue" --output text)

aws apigateway update-method \
  --rest-api-id $API_ID \
  --resource-id $RESOURCE_ID \
  --http-method GET \
  --region eu-west-1 \
  --patch-operations \
      op=replace,path=/authorizationType,value=CUSTOM \
      op=replace,path=/authorizerId,value=$AUTHORIZER_ID

aws apigateway create-deployment \
  --rest-api-id $API_ID \
  --stage-name prod \
  --region eu-west-1
```

> 🔁 **Repite este bloque completo** cada vez que cambies el código del
> Lambda Authorizer (`02-cloudfront-authorizer-eu-west-1.yaml`) sin cambiar el
> `authorizerId` — el `create-deployment` final es el que hace que API Gateway
> recoja el cambio.

---

## Validación

**1. Bypass bloqueado (endpoint directo, sin pasar por CloudFront):**

```bash
DIRECT_URL=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='DirectEndpointForBypassTest'].OutputValue" --output text)

curl -i "$DIRECT_URL"
```
→ Esperado: `401` (el `IdentitySource` `X-Origin-Verify` falta por completo, así que API Gateway responde directamente sin invocar el Lambda. El `403` solo aparece cuando el header SÍ está presente pero con un valor incorrecto, es decir, cuando el Lambda se ejecuta y devuelve `Deny` explícito)

**2. Acceso correcto vía CloudFront + API Key:**

```bash
CF_URL=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='CloudFrontDomain'].OutputValue" --output text)

PARTNER_A_KEY_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='PartnerAKeyId'].OutputValue" --output text)

PARTNER_A_KEY_VALUE=$(aws apigateway get-api-key \
  --api-key $PARTNER_A_KEY_ID --include-value --region eu-west-1 \
  --query "value" --output text)

curl -i -H "x-api-key: $PARTNER_A_KEY_VALUE" "$CF_URL"
```
→ Esperado: `200` con el JSON del backend

**3. Acceso vía CloudFront SIN API Key:**

```bash
curl -i "$CF_URL"
```
→ Esperado: `403` (Usage Plan exige API Key)

**4. Host header incorrecto (simulando domain fronting):**

```bash
curl -i -H "Host: otro-dominio-falso.com" -H "x-api-key: $PARTNER_A_KEY_VALUE" "$CF_URL"
```
→ Esperado: `403` (regla `EnforceHostHeader` del WAF, solo si ya hiciste la FASE 2.5)

---

## Troubleshooting común

| Síntoma | Causa probable | Solución |
|---|---|---|
| `403` con body `{"Message":"User is not authorized to access this resource with an explicit deny in an identity-based policy"}` aunque el secreto coincide exactamente entre Lambda y CloudFront | **Bug de case-sensitivity**: en API REST (v1) el diccionario `event["headers"]` del Authorizer conserva el case original del header (`X-Origin-Verify`), a diferencia de API HTTP (v2) que lo normaliza a minúsculas. Si el código busca `headers.get("x-origin-verify")` en minúsculas, nunca encuentra la clave y siempre deniega, sin importar si el secreto es correcto | Normaliza las claves tú mismo antes de buscar: `headers = {k.lower(): v for k, v in raw_headers.items()}` |
| `403` incluso con API Key correcta | Redeploy del Authorizer sin haber corrido la FASE 3 de nuevo | Revisa logs en CloudWatch `/aws/lambda/practica-waf-origin-check-authorizer` |
| Al borrar `practica-waf-edge`: `Cannot delete authorizer... is referenced in method... HandlerErrorCode: AlreadyExists` | La FASE 3 asoció el Authorizer al método por CLI, fuera de CloudFormation; el stack no ve esa referencia | Ver "Paso 0" del Cleanup: revertir `authorizationType` a `NONE` en el método antes de borrar el stack |
| CloudFront responde `502/504` | El `OriginRequestPolicy` no reenvía `x-api-key`, o hay una respuesta cacheada antigua | Confirma `Managed-AllViewerExceptHostHeader`; invalida caché si hace falta |
| Deploy del WAF falla con `InvalidParameterException` sobre `Scope` | Intentaste desplegar `01-waf-us-east-1.yaml` en una región distinta de `us-east-1` | El WebACL de scope `CLOUDFRONT` **solo** se crea en `us-east-1` |
| `EnforceHostHeader` no bloquea nada | Olvidaste la 🔁 FASE 2.5 (redeploy del WAF con `AllowedDomain` relleno) | Repite el bloque de la FASE 2.5 |
| `update-method` da `NotFoundException` | `API_ID`/`RESOURCE_ID` vacíos porque la Fase 0 no terminó | Revisa `aws cloudformation describe-stacks --stack-name practica-waf-backend`, espera `CREATE_COMPLETE` |
| El bypass directo NO se bloquea | Olvidaste la FASE 3 (asociar Authorizer al método) | Repite `update-method` + `create-deployment` |

---

## Cleanup (obligatorio)

⚠️ **Paso 0 — Desasocia el Authorizer del método antes de nada.**
Como la FASE 3 asocia el Authorizer al método `GET /partners` por CLI (fuera
de CloudFormation, a propósito), el stack `practica-waf-edge` no tiene
visibilidad de esa referencia. Si intentas borrarlo directamente, fallará con:

```
Cannot delete authorizer 'practica-origin-check-authorizer', is referenced
in method: GET//partners (Service: ApiGateway, Status Code: 409, HandlerErrorCode: AlreadyExists)
```

Revierte la asociación primero:

```bash
API_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-backend --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='ApiId'].OutputValue" --output text)

RESOURCE_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-backend --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='ResourceId'].OutputValue" --output text)

aws apigateway update-method \
  --rest-api-id $API_ID \
  --resource-id $RESOURCE_ID \
  --http-method GET \
  --region eu-west-1 \
  --patch-operations \
      op=replace,path=/authorizationType,value=NONE \
      op=replace,path=/authorizerId,value=""

aws apigateway create-deployment \
  --rest-api-id $API_ID \
  --stage-name prod \
  --region eu-west-1
```

Ahora sí, borra los stacks en **orden inverso** al despliegue:

```bash
aws cloudformation delete-stack --stack-name practica-waf-edge --region eu-west-1
aws cloudformation wait stack-delete-complete --stack-name practica-waf-edge --region eu-west-1

aws cloudformation delete-stack --stack-name practica-waf-acl --region us-east-1
aws cloudformation wait stack-delete-complete --stack-name practica-waf-acl --region us-east-1

aws cloudformation delete-stack --stack-name practica-waf-backend --region eu-west-1
aws cloudformation wait stack-delete-complete --stack-name practica-waf-backend --region eu-west-1
```

> La distribución de CloudFront puede tardar varios minutos en deshabilitarse
> antes de poder eliminarse; si el delete de `practica-waf-edge` se queda
> colgado, es normal — espera.

---