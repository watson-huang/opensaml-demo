package com.hhx.opensamldemo.saml;

import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Assertion;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import javax.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

@Service
public class SamlResponseService {

    @Autowired
    private IdpMetadataManager idpMetadataManager;

    /**
     * 解析并验证SAML Response
     */
    public Assertion processResponse(HttpServletRequest request) throws Exception {
        // 1. 从请求中获取SAMLResponse参数
        String samlResponseBase64 = request.getParameter("SAMLResponse");
        byte[] decoded = Base64.getDecoder().decode(samlResponseBase64);
        String xml = new String(decoded, StandardCharsets.UTF_8);

        // 2. 反序列化XML为Response对象
        Response response = (Response) OpenSAMLSerializationUtils.deserializeSAMLObject(xml);

        // 3. 验证响应（签名、 issuer、有效期等）
        SamlValidationUtils.validateResponse(response, idpMetadataManager.getIDPSSODescriptor());

        // 4. 返回断言（包含用户信息）
        return response.getAssertions().get(0);
    }
}
